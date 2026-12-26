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

mod usage;
pub use usage::{UsageOrigin, UsageProjects};

use crate::assets::{AssetCatalog, AssetKind, AssetRecord};
use crate::build::BuildStore;
use crate::design::DesignStore;
use crate::dsl::{is_valid_interface, ComponentDsl, DslInterfaces};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::provenance::ToolIdentity;
use crate::release::{report_gate, AUDIT_LABEL_RELEASE_MISSING_REPORT};
use crate::requirements::RequirementStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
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
/// 10.1 归档标签（写路径）：遗留资产登记（成功与拒绝同一标签，不再借用市场清单标签）。
pub const AUDIT_LABEL_ASSET_REGISTER: &str = "asset-register";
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

/// 组装 / 消费判定选中的构件解析结果：市场版本记录，或纯遗留资产（无市场版本、靠补录）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedComponent {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub organization: String,
    /// 属主空间（市场版本的属主空间，或补录绑定的属主空间）
    pub owner_space_id: String,
    /// 判定时选中的有效授权（属主空间自用为空）
    pub grant_id: Option<String>,
    /// 纯遗留资产（无市场版本记录）
    pub legacy: bool,
    /// 判定时刻该构件的当前许可证（市场版本记录的 `license`，遗留分支取补录的许可证）；
    /// 蓝图物化据此复核锁里的许可证是否已陈旧（F-4）。
    pub license: Option<LicenseRef>,
}

/// 授权适用性判定的主体：市场版本记录，或旧资产补录记录。
pub(crate) struct GrantSubject<'a> {
    pub organization: &'a str,
    pub owner_space_id: &'a str,
    pub component_id: &'a str,
    pub version: &'a str,
    pub artifact_digest: &'a str,
    /// 纯遗留资产没有市场版本可作版本目标，只认摘要目标授权
    pub digest_only: bool,
}

/// 组装使用记录的确定性 ID：`asm-` + SHA-256(app_id \0 consumer_space_id \0 component_id \0
/// version \0 artifact_digest \0 at_ms) 的前 32 位小写 hex（≤48 字节上限）。
///
/// m-4：幂等键含消费方空间——同毫秒、同 app / 构件 / 版本 / 摘要的两个空间各落一条使用记录。
pub fn assembly_usage_id(
    app_id: &str,
    consumer_space_id: &str,
    component_id: &str,
    version: &str,
    artifact_digest: &str,
    at_ms: u64,
) -> String {
    let mut hasher = Sha256::new();
    for field in [app_id, consumer_space_id, component_id, version, artifact_digest] {
        hasher.update(field.as_bytes());
        hasher.update([0u8]);
    }
    hasher.update(at_ms.to_string().as_bytes());
    let hex: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("asm-{}", &hex[..32])
}

/// 影子资产守卫（补录时点与判定面共用的唯一实现）：该资产的共享目录 `rel_path` 与**另一条**
/// 资产记录相同（规范化后逐段比较、大小写敏感）时返回冲突记录——否则任一空间都能给别人的
/// 目录挂上自己的补录摘要。
fn shadow_conflict<'a>(
    assets: &'a AssetCatalog,
    asset_id: &str,
    asset: &AssetRecord,
    include_nested: bool,
) -> Option<&'a AssetRecord> {
    let target_path = normalize_rel_path(&asset.rel_path);
    assets.records().find(|a| {
        if a.id == asset_id && a.version == asset.version {
            return false;
        }
        let other = normalize_rel_path(&a.rel_path);
        // 目录包含也会使一个版本读取到另一个版本的原件。
        other == target_path || (include_nested && (std::path::Path::new(&other).starts_with(&target_path)
            || std::path::Path::new(&target_path).starts_with(&other)))
    })
}

pub(crate) fn check_original_directory(assets: &AssetCatalog, asset: &AssetRecord) -> Result<(), String> {
    if let Some(other) = shadow_conflict(assets, &asset.id, asset, true) {
        return Err(format!("构件 {}@{} 目录与 {}@{} 重叠", asset.id, asset.version, other.id, other.version));
    }
    Ok(())
}

/// 共享目录相对路径的规范化（逐段比较、大小写敏感：去掉空段与 `.` 段）。
fn normalize_rel_path(path: &str) -> String {
    path.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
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
    /// 16.3 消费发生时的项目归属。旧快照缺失时不可据当前树回填。
    #[serde(default)]
    pub usage_projects: BTreeMap<String, UsageProjects>,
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

impl UsageRecord {
    /// 记录自身结构校验（组装使用记录落账与 WAL 重放共用；不含任何闸门判定——
    /// 重放不得因事后撤回 / 过期而失败）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("使用记录 {}", self.usage_id);
        check_id("使用记录 ID", &self.usage_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("使用记录所属组织", &self.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("使用记录消费方空间", &self.consumer_space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("使用记录消费方项目", &self.consumer_project_id, MAX_MARKET_SCOPE_BYTES)?;
        if !self.blueprint_id.is_empty() {
            check_id("使用记录消费方蓝图 ID", &self.blueprint_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        if !self.release_id.is_empty() {
            check_id("使用记录消费方发布 ID", &self.release_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        check_id("使用记录的构件 ID", &self.component_id, MAX_MARKET_ID_BYTES)?;
        if !is_safe_version(&self.version, MAX_MARKET_VERSION_BYTES) {
            return Err(format!("{who}: 构件版本非法: {:?}", self.version));
        }
        check_digest("使用记录的制品摘要", &self.artifact_digest)?;
        if let Some(grant_id) = &self.grant_id {
            check_id("使用记录的授权 ID", grant_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        check_text("使用记录锁定人", &self.locked_by, MAX_MARKET_TEXT_BYTES)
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
    ///
    /// I-1′：同一 `component_id` 的所有记录——市场版本、旧资产补录、资产目录里 `space_id` 非空的
    /// 资产记录——必须同属一个（组织, 空间）；谁先登记谁定属主，后来的记录必须与之一致，否则拒绝
    /// 并点名冲突记录的（组织, 空间, 摘要）。因此同一组织内跨空间同 ID 同样拒绝（M-8 的收紧）。
    pub fn register_version(
        &mut self,
        assets: &AssetCatalog,
        record: ComponentVersion,
    ) -> Result<(), String> {
        record.validate()?;
        let who = format!("构件 ID {}", record.component_id);
        if let Some(existing) = self.versions.values().find(|v| {
            v.component_id == record.component_id
                && (v.organization != record.organization || v.space_id != record.space_id)
        }) {
            return Err(format!(
                "{who} 的属主已被既有版本 {}@{}（组织 {}，空间 {}，摘要 {}）占用——同一构件 ID 的全部记录必须同属一个（组织, 空间），组织 {} 空间 {} 不得登记",
                existing.component_id,
                existing.version,
                existing.organization,
                existing.space_id,
                existing.artifact_digest,
                record.organization,
                record.space_id
            ));
        }
        if let Some(supplement) = self.legacy_supplements.get(&record.component_id) {
            if supplement.organization != record.organization || supplement.space_id != record.space_id {
                return Err(format!(
                    "{who} 已有旧资产补录（组织 {}，空间 {}，摘要 {}）——同一构件 ID 的全部记录必须同属一个（组织, 空间），组织 {} 空间 {} 不得登记市场版本",
                    supplement.organization,
                    supplement.space_id,
                    supplement.artifact_digest,
                    record.organization,
                    record.space_id
                ));
            }
        }
        if let Some(asset) = assets.assets.get(&record.component_id) {
            if !asset.space_id.is_empty() && asset.space_id != record.space_id {
                return Err(format!(
                    "{who} 的资产记录归属空间 {}，与新版本的属主空间 {} 不一致——同一构件 ID 的全部记录必须同属一个（组织, 空间）",
                    asset.space_id, record.space_id
                ));
            }
        }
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
    ///
    /// 影子资产守卫：该资产的共享目录 `rel_path` 与**另一条**资产记录相同（规范化后逐段比较、
    /// 大小写敏感）时拒绝补录——否则任一空间都能给别人的目录挂上自己的补录摘要。
    /// 覆盖守卫：已存在补录时拒绝再次补录（点名既有组织 / 空间 / 摘要）；三项内容逐字段相同的
    /// 重放视为幂等，返回既有记录（已晋升资产所依据的补录不得被改写）。
    /// I-1′：属主绑定——该 ID 已有市场版本时补录的（组织, 空间）须与之一致；资产记录 `space_id`
    /// 非空时须等于补录属主空间（提前到补录时点，不等到晋升）。
    pub fn supplement_legacy(
        &mut self,
        builds: &BuildStore,
        assets: &AssetCatalog,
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
        let Some(asset) = assets.assets.get(&record.asset_id) else {
            return Err(format!("旧资产不存在: {}", record.asset_id));
        };
        if let Some(other) = shadow_conflict(assets, &record.asset_id, asset, false) {
            return Err(format!(
                "{who} 的共享目录 {} 与另一条资产记录 {} 相同——影子资产不得补录（补录摘要须与资产内容绑定，属专项规格）",
                asset.rel_path, other.id
            ));
        }
        if !asset.space_id.is_empty() && asset.space_id != record.space_id {
            return Err(format!(
                "{who} 归属空间 {} 与补录属主空间 {} 不一致——同一构件 ID 的全部记录必须同属一个（组织, 空间）",
                asset.space_id, record.space_id
            ));
        }
        if let Some(version) = self.versions.values().find(|v| {
            v.component_id == record.asset_id
                && (v.organization != record.organization || v.space_id != record.space_id)
        }) {
            return Err(format!(
                "{who} 已有市场版本 {}@{}（组织 {}，空间 {}，摘要 {}）——同一构件 ID 的全部记录必须同属一个（组织, 空间），组织 {} 空间 {} 不得补录",
                version.component_id,
                version.version,
                version.organization,
                version.space_id,
                version.artifact_digest,
                record.organization,
                record.space_id
            ));
        }
        if let Some(existing) = self.legacy_supplements.get(&record.asset_id) {
            let identical = existing.organization == record.organization
                && existing.space_id == record.space_id
                && existing.artifact_digest == record.artifact_digest
                && existing.license == record.license
                && existing.source == record.source
                && existing.quality == record.quality;
            if identical {
                return Ok(existing.clone());
            }
            return Err(format!(
                "{who} 已有补录（组织 {}，空间 {}，摘要 {}），不得覆盖——补录是已晋升资产所依据的记录",
                existing.organization, existing.space_id, existing.artifact_digest
            ));
        }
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

    /// I-2 / n-7：资产记录登记（`AssetRegister` 这第三条写路径）的闸门——**纯校验、不写**。
    /// 登记侧（daemon 处理器，落盘前）与 WAL 重放臂共用同一实现。
    ///
    /// - 属主绑定（I-2）：该 ID 已有市场版本或旧资产补录时，属主（组织, 空间）取自它们（既有记录
    ///   之间本身不一致则报错点名，不猜属主）；此时 `record.space_id` 必须**非空且等于属主空间**，
    ///   否则拒绝并点名属主（组织, 空间）与记录自称的空间。该 ID 没有任何市场版本 / 补录时放行
    ///   （先到先得，05 既有语义不变）。
    /// - 目录别名（n-7）：规范化后的 `rel_path` 已被**另一条**资产记录占用即拒绝（复用
    ///   `shadow_conflict`）——否则任一空间都能登记一条指向他人遗留资产目录的别名资产，把属主
    ///   挡在补录 / 晋升 / 组装之外。补录时点与判定面的既有守卫保留（纵深）。
    pub fn check_asset_registration(
        &self,
        assets: &AssetCatalog,
        record: &AssetRecord,
    ) -> Result<(), String> {
        self.check_registration(assets, record, true)
    }

    // 老 WAL 允许父子目录，按当年的精确别名规则恢复历史。新消费再隔离双方，
    // 不允许把哪个 ID 先入库变成一种授权。归属和精确别名仍按原规则拒绝。
    pub(crate) fn replay_asset_registration(&self, assets: &AssetCatalog, record: &AssetRecord) -> Result<(), String> {
        self.check_registration(assets, record, false)
    }

    fn check_registration(&self, assets: &AssetCatalog, record: &AssetRecord, include_nested: bool) -> Result<(), String> {
        let who = format!("资产记录 {}", record.id);
        if let Some(other) = shadow_conflict(assets, &record.id, record, include_nested) {
            return Err(format!(
                "{who} 的共享目录 {} 与另一条资产记录 {} 相同——目录别名不得登记（否则被指向的资产会被挡在补录 / 晋升 / 组装之外）",
                record.rel_path, other.id
            ));
        }
        let versions = self.versions_of(&record.id);
        let supplement = self.legacy_supplements.get(&record.id);
        if versions.is_empty() && supplement.is_none() {
            return Ok(());
        }
        let mut owners: BTreeSet<(&str, &str)> = BTreeSet::new();
        for v in &versions {
            owners.insert((v.organization.as_str(), v.space_id.as_str()));
        }
        if let Some(s) = supplement {
            owners.insert((s.organization.as_str(), s.space_id.as_str()));
        }
        if owners.len() > 1 {
            let mut detail: Vec<String> = versions
                .iter()
                .map(|v| {
                    format!(
                        "市场版本 {}@{}（组织 {}，空间 {}）",
                        v.component_id, v.version, v.organization, v.space_id
                    )
                })
                .collect();
            if let Some(s) = supplement {
                detail.push(format!("旧资产补录（组织 {}，空间 {}）", s.organization, s.space_id));
            }
            return Err(format!(
                "构件 ID {} 的既有记录属主本身不一致：{}——同一构件 ID 的全部记录必须同属一个（组织, 空间），不得再登记资产记录",
                record.id,
                detail.join("、")
            ));
        }
        let Some((organization, space_id)) = owners.into_iter().next() else {
            // F-8：这条臂在当前前置下不可达（上面「无版本且无补录」已提前返回），但闸门里的
            // fail-open 臂将来会被静默放行——改成显式失败，点名内部不一致。
            return Err(format!(
                "内部不一致：构件 ID {} 既无市场版本也无旧资产补录，却走到了属主判定——拒绝登记",
                record.id
            ));
        };
        let source = match (versions.first(), supplement) {
            (Some(v), _) => format!("市场版本 {}@{}（摘要 {}）", v.component_id, v.version, v.artifact_digest),
            (None, Some(s)) => format!("旧资产补录（摘要 {}）", s.artifact_digest),
            (None, None) => String::new(),
        };
        if record.space_id.is_empty() {
            return Err(format!(
                "{who} 未声明空间归属，而构件 ID {} 的属主已是（组织 {organization}，空间 {space_id}，{source}）——已有市场版本或旧资产补录的构件 ID，其资产记录必须声明属主空间",
                record.id
            ));
        }
        if record.space_id != space_id {
            return Err(format!(
                "{who} 自称归属空间 {}，与构件 ID {} 的属主（组织 {organization}，空间 {space_id}，{source}）不一致——同一构件 ID 的全部记录必须同属一个（组织, 空间）",
                record.space_id, record.id
            ));
        }
        Ok(())
    }

    /// 一键封装（4.06）：把既有项目封装为构件版本——来源项目 / 空间、提交、摘要与构件声明
    /// 全部显式输入；可执行类别须带通过校验的构件声明，数据集 / 解决方案不得携带行为声明。
    /// 登记走 `register_version` 同一路径（含 I-1′ 的属主绑定）。
    pub fn encapsulate(
        &mut self,
        assets: &AssetCatalog,
        input: EncapsulationInput,
    ) -> Result<EncapsulationOutcome, String> {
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
        self.register_version(assets, record)?;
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
    /// 目标版本的属主空间；登记时已过期的授权拒绝。摘要目标的匹配集含组织内带该摘要的市场版本
    /// 与旧资产补录（m-3），属主空间须唯一且等于签发空间。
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
                // m-3：匹配集 = 组织内带该摘要的市场版本 ∪ 组织内带该摘要的旧资产补录——
                // 纯遗留资产的跨空间复用（4.06）由此可显式授权；属主空间仍须唯一且等于签发空间。
                let matched: Vec<&ComponentVersion> = self
                    .versions
                    .values()
                    .filter(|v| {
                        v.organization == record.organization && v.artifact_digest == *artifact_digest
                    })
                    .collect();
                let matched_supplements: Vec<&LegacySupplement> = self
                    .legacy_supplements
                    .values()
                    .filter(|s| {
                        s.organization == record.organization && s.artifact_digest == *artifact_digest
                    })
                    .collect();
                if matched.is_empty() && matched_supplements.is_empty() {
                    return Err(format!(
                        "{who} 的目标摘要 {artifact_digest} 在组织 {} 内没有已登记的构件版本，也没有该摘要的旧资产补录",
                        record.organization
                    ));
                }
                if let Some(revoked) = matched.iter().find(|v| v.status == VersionStatus::Revoked) {
                    return Err(format!(
                        "{AUDIT_LABEL_MARKET_REVOKED}: {who} 的目标摘要 {artifact_digest} 命中的构件 {}@{} 已撤回，不得新增授权",
                        revoked.component_id, revoked.version
                    ));
                }
                let mut spaces: BTreeSet<&str> = matched.iter().map(|v| v.space_id.as_str()).collect();
                spaces.extend(matched_supplements.iter().map(|s| s.space_id.as_str()));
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

    /// 授权与被消费对象在结构上是否对得上（组织 / 签发空间 / 被授权空间 / 目标），不含有效期。
    fn grant_matches(
        grant: &GrantRecord,
        subject: &GrantSubject<'_>,
        consumer_space_id: &str,
    ) -> Result<(), String> {
        let who = format!("授权 {}", grant.grant_id);
        if grant.organization != subject.organization {
            return Err(format!(
                "{who} 不属于组织 {}（实际 {}）",
                subject.organization, grant.organization
            ));
        }
        if grant.space_id != subject.owner_space_id {
            return Err(format!(
                "{who} 的签发空间 {} 不是构件 {}@{} 的属主空间 {}——摘要目标授权只覆盖签发空间自己的版本",
                grant.space_id, subject.component_id, subject.version, subject.owner_space_id
            ));
        }
        if !grant.grantee_spaces.iter().any(|s| s == consumer_space_id) {
            return Err(format!(
                "{who} 的被授权空间 {:?} 不含 {}",
                grant.grantee_spaces, consumer_space_id
            ));
        }
        if subject.digest_only && !matches!(grant.target, GrantTarget::Digest { .. }) {
            return Err(format!(
                "{who} 的目标不是摘要目标，无法覆盖旧资产 {} 的补录摘要 {}",
                subject.component_id, subject.artifact_digest
            ));
        }
        if !grant.covers(subject.component_id, subject.version, subject.artifact_digest) {
            return Err(format!(
                "{who} 的目标与构件 {}@{}（摘要 {}）不匹配",
                subject.component_id, subject.version, subject.artifact_digest
            ));
        }
        Ok(())
    }

    /// M-1 / M-2 / M-3 共用的授权适用性判定：组织一致、签发空间必须是该版本的属主空间、
    /// 被授权空间含消费空间、目标覆盖（版本 + 摘要）、未过期。消费锁定与组装判定都只调它。
    pub(crate) fn grant_applies(
        &self,
        grant: &GrantRecord,
        subject: &GrantSubject<'_>,
        consumer_space_id: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        Self::grant_matches(grant, subject, consumer_space_id)?;
        if at_ms > grant.valid_until_ms {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 授权 {} 已于 {} 过期（当前 {}），阻止新项目使用构件 {}@{}",
                grant.grant_id, grant.valid_until_ms, at_ms, subject.component_id, subject.version
            ));
        }
        Ok(())
    }

    /// 组装面（无客户端指定授权 ID）选出适用授权：按授权 ID 升序取第一条完全适用的；
    /// 全部不适用时区分「过期」与「无授权」，并点名最接近的候选授权与不适用原因。
    fn select_grant(
        &self,
        subject: &GrantSubject<'_>,
        consumer_space_id: &str,
        now_ms: u64,
    ) -> Result<String, String> {
        let mut expired: Option<&GrantRecord> = None;
        let mut near_miss: Option<String> = None;
        for grant in self.grants.values() {
            match Self::grant_matches(grant, subject, consumer_space_id) {
                Ok(()) => {
                    if now_ms <= grant.valid_until_ms {
                        return Ok(grant.grant_id.clone());
                    }
                    if expired.map_or(true, |g| grant.valid_until_ms > g.valid_until_ms) {
                        expired = Some(grant);
                    }
                }
                Err(reason) => {
                    let structural = grant.grantee_spaces.iter().any(|s| s == consumer_space_id)
                        && grant.covers(subject.component_id, subject.version, subject.artifact_digest);
                    if structural && near_miss.is_none() {
                        near_miss = Some(format!("（候选授权 {} 不适用：{reason}）", grant.grant_id));
                    }
                }
            }
        }
        if let Some(grant) = expired {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 授权 {} 已于 {} 过期（当前 {now_ms}），空间 {} 不得新组装构件 {}@{}",
                grant.grant_id, grant.valid_until_ms, consumer_space_id, subject.component_id, subject.version
            ));
        }
        Err(format!(
            "{AUDIT_LABEL_MARKET_GRANT}: 空间 {} 组装构件 {}@{} 须有有效授权（属主空间 {}，组织 {}）——跨空间复用须按组织授权并锁定摘要{}",
            consumer_space_id,
            subject.component_id,
            subject.version,
            subject.owner_space_id,
            subject.organization,
            near_miss.unwrap_or_default()
        ))
    }

    /// I-1：构件资产 → 市场解析 + 闸门判定的**唯一**实现（`lines::build_deployment_in_market`
    /// 与 `assembly_consumption` 都只调它）。按构件资产 ID 逐个判定，fail-closed：
    ///
    /// 1. 该 ID 在市场有版本记录且存在 `version == 资产版本串` 的一条 → 非可执行类别 / 已撤回 /
    ///    `require_verified` 时须受控 / 跨空间须有适用授权（`grant_applies` 口径）。
    /// 2. 该 ID 在市场有版本记录但没有一条匹配资产版本串 → 拒绝，点名 ID、资产版本串与市场已登记
    ///    的版本串列表（不得静默跳过闸门）。
    /// 3. 该 ID 在市场没有任何版本记录（纯遗留资产）→ `require_verified` 时须已验证（文案沿用
    ///    05 既有那条），须有补录（缺则 `unsupplemented`），资产归属空间须与补录属主空间一致，
    ///    跨空间须有覆盖补录摘要的未过期授权（无授权 `market-grant`、过期 `grant-expired`）。
    ///
    /// F-1：「已验证」只在这里判定（版本分支看版本状态，遗留分支看资产记录 `shared_verified`）；
    /// 两条市场感知路径的蓝图前置不再要求资产记录已晋升。
    pub(crate) fn resolve_component(
        &self,
        assets: &AssetCatalog,
        asset_id: &str,
        consumer_space_id: &str,
        require_verified: bool,
        now_ms: u64,
    ) -> Result<ResolvedComponent, String> {
        let Some(asset) = assets.selected(asset_id) else {
            return Err(format!("{AUDIT_LABEL_MARKET_VERSION}: 构件资产不存在: {asset_id}"));
        };
        let asset_id = asset.id.as_str();
        let versions = self.versions_of(asset_id);
        if !versions.is_empty() {
            // I-1′ 纵深防御（覆盖登记闸门上线前写入的不一致数据）：版本分支不得绕过补录与
            // 资产记录自身的属主绑定——否则为已补录旧资产 ID 登记版本即可整体绕过补录的
            // 跨空间授权闸门，并把属主空间锁在自己资产之外；m-1 同源。
            if let Some(supplement) = self.legacy_supplements.get(asset_id) {
                if let Some(conflict) = versions
                    .iter()
                    .find(|v| v.organization != supplement.organization || v.space_id != supplement.space_id)
                {
                    return Err(format!(
                        "构件 {asset_id} 的市场版本 {}@{}（组织 {}，空间 {}）与旧资产补录（组织 {}，空间 {}，摘要 {}）属主不一致——同一构件 ID 的全部记录必须同属一个（组织, 空间）",
                        conflict.component_id,
                        conflict.version,
                        conflict.organization,
                        conflict.space_id,
                        supplement.organization,
                        supplement.space_id,
                        supplement.artifact_digest
                    ));
                }
            }
            if !asset.space_id.is_empty() {
                if let Some(conflict) = versions.iter().find(|v| v.space_id != asset.space_id) {
                    return Err(format!(
                        "构件 {asset_id} 的资产记录归属空间 {}，与市场版本 {}@{} 的属主空间 {} 不一致——同一构件 ID 的全部记录必须同属一个（组织, 空间）",
                        asset.space_id, conflict.component_id, conflict.version, conflict.space_id
                    ));
                }
            }
            let Some(version) = self.version(asset_id, &asset.version).filter(|v| {
                v.component_id == asset_id && v.version == asset.version
            }) else {
                let registered: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_VERSION}: 构件 {asset_id} 的资产版本串 {} 在市场里没有对应版本记录（市场已登记版本 {registered:?}）——组装须锁定市场版本，不得静默跳过市场闸门",
                    asset.version
                ));
            };
            if versions.iter().any(|v| v.organization != version.organization || v.space_id != version.space_id) {
                return Err(format!("构件 {asset_id} 的市场版本属主不一致"));
            }
            if !version.category.executable() {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 构件 {asset_id}@{} 类别为{}，不得作为可执行构件进入组装（仅可作为数据依赖被引用）",
                    version.version,
                    version.category.name()
                ));
            }
            if version.status == VersionStatus::Revoked {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {asset_id}@{} 已撤回，阻止新组装",
                    version.version
                ));
            }
            if require_verified && version.status != VersionStatus::Controlled {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_UNVERIFIED}: 构件 {asset_id}@{} 尚未受控（未验证），正式产线组装只接受已验证版本",
                    version.version
                ));
            }
            check_original_directory(assets, asset)?;
            let mut grant_id = None;
            if consumer_space_id != version.space_id {
                let subject = GrantSubject {
                    organization: &version.organization,
                    owner_space_id: &version.space_id,
                    component_id: &version.component_id,
                    version: &version.version,
                    artifact_digest: &version.artifact_digest,
                    digest_only: false,
                };
                grant_id = Some(self.select_grant(&subject, consumer_space_id, now_ms)?);
            }
            return Ok(ResolvedComponent {
                component_id: asset_id.into(),
                version: version.version.clone(),
                artifact_digest: version.artifact_digest.clone(),
                organization: version.organization.clone(),
                owner_space_id: version.space_id.clone(),
                grant_id,
                legacy: false,
                license: version.license.clone(),
            });
        }

        if assets.assets[asset_id].version != asset.version {
            return Err(format!("{AUDIT_LABEL_MARKET_VERSION}: 新增构件版本必须独立登记市场版本"));
        }
        // F-1：遗留分支的「已验证」判定——放在补录 / 影子 / 归属判定之前，与 05 既有路径
        // （`precheck_components` 的 `require_verified`）的拒绝顺序与文案保持一致；判定本身不变
        // （放行集合不变，只是未晋升资产的拒绝文案不被补录缺失等后续判定抢先）。
        if require_verified && !asset.shared_verified {
            return Err(format!(
                "构件资产 {asset_id} 尚未通过总厂「组件集成及共享」验证，禁止用于正式组装发布"
            ));
        }
        let Some(supplement) = self.legacy_supplements.get(asset_id) else {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_UNSUPPLEMENTED}: 旧资产 {asset_id} 未补录，缺质量、许可证、来源——须先补质量、许可证和来源后才允许组装"
            ));
        };
        // m-2：影子资产守卫扩到判定面（补录时点检查之外，事后登记的同目录资产记录同样拦住）。
        if let Some(other) = shadow_conflict(assets, asset_id, asset, true) {
            return Err(format!(
                "旧资产 {asset_id} 的共享目录 {} 与另一条资产记录 {} 相同——影子资产不得进入组装（补录摘要须与资产内容绑定，属专项规格）",
                asset.rel_path, other.id
            ));
        }
        if !asset.space_id.is_empty() && asset.space_id != supplement.space_id {
            return Err(format!(
                "旧资产 {asset_id} 归属空间 {} 与补录属主空间 {} 不一致",
                asset.space_id, supplement.space_id
            ));
        }
        let mut grant_id = None;
        if consumer_space_id != supplement.space_id {
            let subject = GrantSubject {
                organization: &supplement.organization,
                owner_space_id: &supplement.space_id,
                component_id: asset_id,
                version: &asset.version,
                artifact_digest: &supplement.artifact_digest,
                digest_only: true,
            };
            grant_id = Some(self.select_grant(&subject, consumer_space_id, now_ms)?);
        }
        Ok(ResolvedComponent {
            component_id: asset_id.into(),
            version: asset.version.clone(),
            artifact_digest: supplement.artifact_digest.clone(),
            organization: supplement.organization.clone(),
            owner_space_id: supplement.space_id.clone(),
            grant_id,
            legacy: true,
            license: Some(supplement.license.clone()),
        })
    }

    /// M-6：组装式复用的使用记录（**纯校验、不写**）。逐构件调 `resolve_component`
    /// （`require_verified = true`），产出使用记录（可执行、蓝图 / 发布为空、授权为判定选中的那条）。
    /// 蓝图前置（构件类别 / 资产存在 / 重复引用）与 `AssemblyPlan::build_deployment` 共用同一实现
    /// （m-7），使本方法单独使用时也不漏判；F-1 起这份前置固定传 `require_verified = false`——
    /// 「已验证」只由 `resolve_component` 判定（版本受控 / 遗留资产已晋升）。
    pub fn assembly_consumption(
        &self,
        assets: &AssetCatalog,
        consumer_space_id: &str,
        consumer_project_id: &str,
        component_asset_ids: &[String],
        by: &str,
        at_ms: u64,
    ) -> Result<Vec<UsageRecord>, String> {
        check_id("组装消费方空间", consumer_space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("组装消费方项目", consumer_project_id, MAX_MARKET_SCOPE_BYTES)?;
        check_text("组装锁定人", by, MAX_MARKET_TEXT_BYTES)?;
        crate::lines::AssemblyPlan::precheck_components(assets, component_asset_ids, false)
            .map_err(|e| e.to_string())?;
        let mut usages = Vec::with_capacity(component_asset_ids.len());
        for id in component_asset_ids {
            let resolved = self.resolve_component(assets, id, consumer_space_id, true, at_ms)?;
            usages.push(UsageRecord {
                usage_id: assembly_usage_id(
                    consumer_project_id,
                    consumer_space_id,
                    &resolved.component_id,
                    &resolved.version,
                    &resolved.artifact_digest,
                    at_ms,
                ),
                organization: resolved.organization.clone(),
                consumer_space_id: consumer_space_id.into(),
                consumer_project_id: consumer_project_id.into(),
                blueprint_id: String::new(),
                release_id: String::new(),
                component_id: resolved.component_id.clone(),
                version: resolved.version.clone(),
                artifact_digest: resolved.artifact_digest.clone(),
                grant_id: resolved.grant_id.clone(),
                executable: true,
                locked_by: by.into(),
                at_ms,
            });
        }
        Ok(usages)
    }

    /// M-6：使用记录落账（按 `usage_id` 幂等：已存在则跳过、不报错；只做记录自身结构校验，
    /// 不重跑闸门——WAL 重放不得因事后撤回 / 过期而失败）。
    pub fn append_usages(&mut self, usages: Vec<UsageRecord>) -> Result<(), String> {
        self.append_usages_with_projects(None, usages)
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
            self.grant_applies(
                grant,
                &GrantSubject {
                    organization: &record.organization,
                    owner_space_id: &record.space_id,
                    component_id: &record.component_id,
                    version: &record.version,
                    artifact_digest: &record.artifact_digest,
                    digest_only: false,
                },
                &input.consumer_space_id,
                input.at_ms,
            )?;
        } else if let Some(grant_id) = input.grant_id.as_deref() {
            // M-3：属主空间消费携带授权 ID 时套用与跨空间分支相同的校验（存在 / 同组织 /
            // 签发空间 / 被授权空间 / 覆盖该版本+摘要 / 未过期），不符即拒并点名——否则使用记录
            // 会挂在与该次使用无关的授权名下，污染并外泄该授权的受影响清单。
            let grant = self
                .grants
                .get(grant_id)
                .ok_or_else(|| format!("授权不存在: {grant_id}"))?;
            self.grant_applies(
                grant,
                &GrantSubject {
                    organization: &record.organization,
                    owner_space_id: &record.space_id,
                    component_id: &record.component_id,
                    version: &record.version,
                    artifact_digest: &record.artifact_digest,
                    digest_only: false,
                },
                &input.consumer_space_id,
                input.at_ms,
            )?;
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

    /// 判定「带授权的依赖」是否可解析（10.1 晋升与 10.2 蓝图物化共用的唯一实现）：
    /// 授权须存在；依赖版本须已登记、未撤回、与属主同组织；授权须适用（复用 `grant_matches`：
    /// 组织一致、签发空间 = 依赖版本的属主空间、被授权空间含属主所在空间、目标覆盖该依赖）；
    /// 在 `at_ms` 未过期。`moment` 只用于过期文案的时刻措辞（`晋升` / `物化`）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_dependency_grant(
        &self,
        owner_key: &str,
        owner_organization: &str,
        owner_space_id: &str,
        dep_component_id: &str,
        dep_version: &str,
        grant_id: &str,
        at_ms: u64,
        moment: &str,
    ) -> Result<(), String> {
        let dep_key = version_key(dep_component_id, dep_version);
        let Some(grant) = self.grants.get(grant_id) else {
            return Err(format!(
                "构件 {owner_key} 的依赖 {dep_key} 引用的授权 {grant_id} 不存在——依赖授权须可解析"
            ));
        };
        let Some(dep_record) = self.versions.get(&dep_key) else {
            return Err(format!(
                "构件 {owner_key} 的依赖 {dep_key} 引用的授权 {grant_id} 无法解析：依赖版本未登记"
            ));
        };
        if dep_record.status == VersionStatus::Revoked {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {owner_key} 的依赖 {dep_key}（引用的授权 {grant_id}）已撤回，不得作为受控版本的依赖"
            ));
        }
        if dep_record.organization != owner_organization {
            return Err(format!(
                "构件 {owner_key} 的依赖 {dep_key}（引用的授权 {grant_id}）属于组织 {}，与晋升版本所属组织 {} 不一致",
                dep_record.organization, owner_organization
            ));
        }
        let subject = GrantSubject {
            organization: &dep_record.organization,
            owner_space_id: &dep_record.space_id,
            component_id: &dep_record.component_id,
            version: &dep_record.version,
            artifact_digest: &dep_record.artifact_digest,
            digest_only: false,
        };
        if let Err(reason) = Self::grant_matches(grant, &subject, owner_space_id) {
            return Err(format!(
                "构件 {owner_key} 的依赖 {dep_key} 引用的授权 {grant_id} 不适用: {reason}"
            ));
        }
        if at_ms > grant.valid_until_ms {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_GRANT_EXPIRED}: 构件 {owner_key} 的依赖 {dep_key} 引用的授权 {grant_id} 已于 {} 过期（{moment}时刻 {}）",
                grant.valid_until_ms, at_ms
            ));
        }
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
        // M-7 / m-6：依赖携带的授权 ID 必须解析——授权须存在；依赖版本须已登记、未撤回、与晋升
        // 版本同组织；授权须适用（复用 `grant_matches`：组织一致、签发空间 = 依赖版本的属主空间、
        // 被授权空间含晋升版本所在空间、目标覆盖该依赖）；在晋升时刻未过期。不符即拒并点名依赖与授权 ID。
        for dependency in &record.dependencies {
            let Some(grant_id) = dependency.grant_id.as_deref() else {
                continue;
            };
            self.check_dependency_grant(
                &key,
                &record.organization,
                &record.space_id,
                &dependency.component_id,
                &dependency.version,
                grant_id,
                at_ms,
                "晋升",
            )?;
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
        // m-2：影子资产守卫扩到判定面——补录之后才登记的同目录资产记录同样拦住晋升。
        if let Some(other) = shadow_conflict(assets, asset_id, &asset, false) {
            return Err(format!(
                "旧资产 {asset_id} 的共享目录 {} 与另一条资产记录 {} 相同——影子资产不得晋升（补录摘要须与资产内容绑定，属专项规格）",
                asset.rel_path, other.id
            ));
        }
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
        market.register_version(&AssetCatalog::default(), version(id, ver, ComponentCategory::Business, digest)).unwrap();
        market
            .supplement_version(&fx.builds, id, ver, license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, id, ver, "alice", 6_500)
            .unwrap();
    }

    // —— 测试 ——

    /// D-24：`blueprint_fixtures.rs`（被 blueprint.rs / preview.rs 的测试 `include!`）与本文件的
    /// 夹具区今天逐字节相同，但此前没有钉住机制——改一处必须同步另一处，这里按「从测试模块开头到
    /// `// —— 测试 ——` 标记」的整段逐字节相等钉住（双向：任一处多、少、改一个字节都失败）。
    #[test]
    fn fixture_region_stays_byte_identical_with_blueprint_fixtures() {
        let fixtures = include_str!("blueprint_fixtures.rs");
        let market_source = include_str!("market.rs");
        const START: &str = "#[cfg(test)]\nmod tests {\n";
        const END: &str = "    // —— 测试 ——";
        let start = market_source
            .find(START)
            .expect("market.rs 测试模块开头")
            + START.len();
        let end = market_source[start..]
            .find(END)
            .map(|i| start + i)
            .expect("market.rs 夹具区结束标记");
        // 夹具区在 `// —— 测试 ——` 标记前恰好比 `blueprint_fixtures.rs` 多一个换行（分隔空行）
        let region = market_source[start..end]
            .strip_suffix('\n')
            .expect("market.rs 夹具区以换行结束");
        assert_eq!(
            region, fixtures,
            "market.rs 的夹具区与 blueprint_fixtures.rs 已漂移——改一处须同步另一处"
        );
    }

    #[test]
    fn versions_coexist_and_query_by_id_version_digest_and_category() {
        let mut market = MarketStore::default();
        market.register_version(&AssetCatalog::default(), version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
        market.register_version(&AssetCatalog::default(), version("biz-sensor", "2.0.0", ComponentCategory::Business, D2)).unwrap();
        market.register_version(&AssetCatalog::default(), version("algo-det", "1.0.0", ComponentCategory::Algorithm, D)).unwrap();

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
        let dup = market.register_version(&AssetCatalog::default(), version("biz-sensor", "1.0.0", ComponentCategory::Business, D));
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
            market.register_version(&AssetCatalog::default(), v)
        };
        assert!(bad_interface("sensor.read").is_err(), "接口须为 name@major");
        assert!(bad_interface("sensor read@1").is_err());
        assert!(bad_interface("sensor.read@x").is_err());
        assert!(market.versions.is_empty(), "被拒的记录不得入库");

        let mut bad_path = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_path.entrypoint = Some("../evil.sh".into());
        assert!(market.register_version(&AssetCatalog::default(), bad_path).is_err());

        let mut bad_input = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_input.inputs = vec!["raw".into()];
        assert!(market.register_version(&AssetCatalog::default(), bad_input).is_err());

        let mut bad_digest = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        bad_digest.artifact_digest = String::new();
        assert!(market.register_version(&AssetCatalog::default(), bad_digest).is_err());

        let mut self_promoted = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        self_promoted.status = VersionStatus::Controlled;
        assert!(market.register_version(&AssetCatalog::default(), self_promoted).is_err(), "登记不得自封受控");

        // 数据集依赖须带授权 ID；可执行类别须有行为入口
        let mut dep = version("biz-a", "1.0.0", ComponentCategory::Business, D);
        dep.dependencies = vec![DependencyRef {
            category: ComponentCategory::Dataset,
            component_id: "ds-1".into(),
            version: "1.0.0".into(),
            grant_id: None,
        }];
        assert!(market.register_version(&AssetCatalog::default(), dep.clone()).is_err(), "数据集依赖缺授权 ID 必须被拒");
        dep.dependencies[0].grant_id = Some("g-ds".into());
        market.register_version(&AssetCatalog::default(), dep).unwrap();

        let mut no_entry = version("biz-b", "1.0.0", ComponentCategory::Business, D);
        no_entry.entrypoint = None;
        assert!(market.register_version(&AssetCatalog::default(), no_entry).is_err(), "可执行类别缺行为入口必须被拒");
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
            market.register_version(&AssetCatalog::default(), v).unwrap();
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
            let err = market.register_version(&AssetCatalog::default(), with_entry).unwrap_err();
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
        assert!(market.supplement_legacy(&fx.builds, &catalog, no_license).is_err());

        // 质量证据不真实：构建不存在 / 报告不属于该构建 / 摘要不一致
        let ghost = legacy_supplement("comp-a", D, "bld-ghost");
        assert!(market.supplement_legacy(&fx.builds, &catalog, ghost).is_err(), "不存在的构建不得作为质量证据");
        let mut wrong_report = legacy_supplement("comp-a", D, "bld-1");
        wrong_report.quality.report_ids = vec!["bld-x-rep-0".into()];
        assert!(market.supplement_legacy(&fx.builds, &catalog, wrong_report).is_err());
        let mismatched = legacy_supplement("comp-a", D2, "bld-1");
        let err = market.supplement_legacy(&fx.builds, &catalog, mismatched).unwrap_err();
        assert!(err.contains(D2) && err.contains(D), "摘要不符须点名两个摘要: {err}");

        // 三要件齐备且证据真实：补录成功；晋升走报告闸门
        market.supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-a", D, "bld-1")).unwrap();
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
        market.supplement_legacy(&builds, &catalog, legacy_supplement("comp-a", D, "bld-1")).unwrap();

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
        market.register_version(&AssetCatalog::default(), version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();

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
        market.register_version(&AssetCatalog::default(), version("biz-sensor", "2.0.0", ComponentCategory::Business, D2)).unwrap();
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
        market.register_version(&AssetCatalog::default(), version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
        market.register_version(&AssetCatalog::default(), version("ds-train", "1.0.0", ComponentCategory::Dataset, D)).unwrap();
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
        let outcome = market.encapsulate(&AssetCatalog::default(), input.clone()).unwrap();
        assert_eq!(outcome.version.component_id, "biz-sensor");
        assert_eq!(outcome.version.version, "1.0.0");
        assert_eq!(outcome.version.entrypoint.as_deref(), Some("hook.sh"));
        assert_eq!(outcome.record.source_project_id, "proj-1");
        assert_eq!(outcome.record.source_commit, "c0ffee");
        assert_eq!(market.encapsulations.len(), 1);

        // 同一（ID, 版本）不得重复封装
        assert!(market.encapsulate(&AssetCatalog::default(), input.clone()).is_err());

        // 数据集封装不得携带行为声明
        let dataset = EncapsulationInput {
            category: ComponentCategory::Dataset,
            declaration: Some(declaration),
            ..input.clone()
        };
        let err = market.encapsulate(&AssetCatalog::default(), dataset).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_NON_EXECUTABLE), "{err}");

        // 可执行类别缺构件声明：拒绝
        let missing = EncapsulationInput {
            declaration: None,
            dependencies: Vec::new(),
            ..input
        };
        assert!(market.encapsulate(&AssetCatalog::default(), missing).is_err());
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
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("legacy-supplemented", D, "bld-1"))
            .unwrap();
        market.supplement_legacy(&fx.builds, &catalog, legacy_supplement("legacy-verified", D, "bld-1")).unwrap();
        market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "legacy-verified", "alice", 9_000)
            .unwrap();
        market.register_version(&catalog, version("biz-sensor", "1.0.0", ComponentCategory::Business, D)).unwrap();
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
        market.register_version(&catalog, version("ds-train", "1.0.0", ComponentCategory::Dataset, D2)).unwrap();
        let err = plan(&["ds-train"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 8_000)
            .unwrap_err();
        assert!(err.to_string().contains("ds-train"), "{err}");
        assert!(err.to_string().contains("数据集"), "{err}");

        // 同 ID 多版本并存：数据集版本不拖累业务版本的组装（按资产自身版本匹配判定）
        catalog.register(legacy_asset("multi-comp", "2.0.0")).unwrap();
        market.register_version(&catalog, version("multi-comp", "1.0.0", ComponentCategory::Dataset, D2)).unwrap();
        market.register_version(&catalog, version("multi-comp", "2.0.0", ComponentCategory::Business, D)).unwrap();
        assert!(plan(&["multi-comp"], SPACE)
            .build_deployment_in_market(&catalog, &market, false, 8_000)
            .is_ok());

        // 正式产线（require_verified）只接受已验证（受控）版本：草稿版本市场记录即使资产目录已晋升也拒
        catalog.register(legacy_asset("biz-draft", "1.0.0")).unwrap();
        catalog.promote("biz-draft").unwrap();
        market.register_version(&catalog, version("biz-draft", "1.0.0", ComponentCategory::Business, D)).unwrap();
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
        market.register_version(&catalog, version("biz-other", "1.0.0", ComponentCategory::Business, D)).unwrap();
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
                notices: Vec::new(),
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
            .supplement_legacy(&stale.builds, &stale.assets, legacy_supplement("comp-legacy", D, "bld-1"))
            .unwrap();
        assert!(stale.apply(&stale_op).is_err(), "旧式 AssetPromote 不得旁路晋升");
        assert!(!stale.assets.assets["comp-legacy"].shared_verified);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // —— 修复轮 1（I-1 / M-1..M-9）回归 ——

    fn version_in(
        org: &str,
        space: &str,
        id: &str,
        ver: &str,
        category: ComponentCategory,
        digest: &str,
    ) -> ComponentVersion {
        let mut v = version(id, ver, category, digest);
        v.organization = org.into();
        v.space_id = space.into();
        v
    }

    fn assembly_plan(space: &str, ids: &[&str]) -> AssemblyPlan {
        AssemblyPlan {
            app_id: "edge-iot-hub".into(),
            space_id: space.into(),
            line: LineKind::Component,
            component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
            target: DeployTarget::EdgeArm64,
        }
    }

    #[test]
    fn nested_historical_assets_are_quarantined_and_version_grants_expire_independently() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        for (id, version, path) in [
            ("parent", "1.0.0", "components/a"),
            ("child", "1.0.0", "components/a/sub"),
            ("parent", "2.0.0", "components/b"),
        ] {
            let mut rec = legacy_asset(id, version);
            rec.space_id = SPACE.into();
            rec.rel_path = path.into();
            catalog.register(rec).unwrap();
            controlled_version(&fx, &mut market, id, version, D);
        }
        for id in ["parent", "child"] {
            let err = market.resolve_component(&catalog, id, SPACE, true, 7_100).unwrap_err();
            assert!(err.contains("重叠"), "{err}");
            let err = crate::assembler::verify_original(id, &catalog, &market, std::path::Path::new(".")).unwrap_err();
            assert!(err.contains("重叠"), "{err}");
        }
        market.register_grant(grant("old", OTHER, "parent", "1.0.0", 10_000)).unwrap();
        market.register_grant(grant("new", OTHER, "parent", "2.0.0", 8_000)).unwrap();
        let lookup = |at| market.resolve_component(&catalog, "parent@2.0.0", OTHER, true, at);
        assert_eq!(lookup(7_500).unwrap().grant_id.as_deref(), Some("new"));
        assert!(lookup(8_001).unwrap_err().contains("grant-expired"));
    }

    #[test]
    fn component_versions_keep_the_original_id_and_reject_aliases_or_wrong_owners() {
        let mut first = legacy_asset("comp-v", "1.0.0");
        first.space_id = SPACE.into();
        let old = serde_json::json!({"assets": {"comp-v": first}});
        let mut catalog: AssetCatalog = serde_json::from_value(old).unwrap();
        let mut second = first.clone();
        second.version = "2.0.0".into();
        let market = MarketStore::default();
        assert!(market.check_asset_registration(&catalog, &second).is_err());
        second.rel_path = "components/comp-v-next".into();
        let mut foreign = second.clone();
        foreign.space_id = OTHER.into();
        assert!(catalog.register(foreign).is_err());
        catalog.register(second.clone()).unwrap();
        assert!(catalog.register(second.clone()).is_err());
        assert_eq!(catalog.assets["comp-v"].version, "1.0.0");
        assert_eq!(catalog.search(Some(AssetKind::Component), None, false).len(), 2);
        let mut alias = legacy_asset("other", "1.0.0");
        alias.rel_path = second.rel_path.clone();
        assert!(market.check_asset_registration(&catalog, &alias).is_err());
        alias.rel_path.push_str("/nested");
        assert!(market.check_asset_registration(&catalog, &alias).is_err());
        let restored: AssetCatalog = serde_json::from_slice(&serde_json::to_vec(&catalog).unwrap()).unwrap();
        assert_eq!(restored, catalog);
        let resolve = |ids: &[&str]| assembly_plan(SPACE, ids).build_deployment(&restored, false);
        assert!(resolve(&["comp-v@3.0.0"]).is_err());
        assert!(resolve(&["comp-v", "comp-v@2.0.0"]).is_err());
        assert_eq!(resolve(&["comp-v@2.0.0"]).unwrap().resolved_assets, ["comp-v@2.0.0 (components/comp-v-next)"]);
    }

    /// I-1 / 探针 P1：资产版本串在市场里没有对应版本记录时，组装必须拒绝并点名
    /// （资产版本串 + 市场已登记的版本串），不得静默跳过四道闸门。
    #[test]
    fn assembly_rejects_asset_version_without_matching_market_version() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-x", "1.0.0")).unwrap();
        controlled_version(&fx, &mut market, "comp-x", "2.0.0", D);
        market.revoke_version("comp-x", "2.0.0", "缺陷", "alice", 8_500).unwrap();

        let err = assembly_plan(SPACE, &["comp-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("comp-x"), "{msg}");
        assert!(
            msg.contains("1.0.0") && msg.contains("2.0.0"),
            "须点名资产版本串与市场已登记版本: {msg}"
        );

        // 同一 ID 的数据集版本也不得因版本串错配而被绕过
        let mut catalog2 = AssetCatalog::default();
        catalog2.register(legacy_asset("ds-x", "1.0.0")).unwrap();
        market.register_version(&catalog2, version("ds-x", "2.0.0", ComponentCategory::Dataset, D2)).unwrap();
        assert!(assembly_plan(SPACE, &["ds-x"])
            .build_deployment_in_market(&catalog2, &market, false, 9_000)
            .is_err());
    }

    /// I-1：纯遗留资产（无市场版本）须有补录；跨空间组装须有覆盖补录摘要的未过期授权。
    #[test]
    fn legacy_assembly_requires_supplement_and_cross_space_grant() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("legacy-x", "1.0.0")).unwrap();

        // 未补录：拒绝并点名缺质量 / 许可证 / 来源
        let err = assembly_plan(SPACE, &["legacy-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_UNSUPPLEMENTED), "{err}");
        for missing in ["质量", "许可证", "来源"] {
            assert!(err.to_string().contains(missing), "{err}");
        }

        market.supplement_legacy(&fx.builds, &catalog, legacy_supplement("legacy-x", D, "bld-1")).unwrap();

        // 属主空间自身组装：通过
        assert!(assembly_plan(SPACE, &["legacy-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .is_ok());

        // 跨空间无授权：拒绝（market-grant，点名空间与构件）
        let err = assembly_plan(OTHER, &["legacy-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_GRANT), "{err}");
        assert!(err.to_string().contains("legacy-x"), "{err}");

        // 覆盖补录摘要的授权（直接入库：登记侧只认市场版本，遗留摘要授权由判定面兜底）
        market.grants.insert(
            "g-legacy".into(),
            GrantRecord {
                grant_id: "g-legacy".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                grantee_spaces: vec![OTHER.into()],
                target: GrantTarget::Digest { artifact_digest: D.into() },
                valid_until_ms: 9_500,
                granted_by: "alice".into(),
                at_ms: 7_000,
            },
        );
        assert!(assembly_plan(OTHER, &["legacy-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .is_ok());
        // 过期：点名授权 ID 与过期时刻
        let err = assembly_plan(OTHER, &["legacy-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_501)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.to_string().contains("g-legacy") && err.to_string().contains("9500"), "{err}");
    }

    /// I-1 / 探针 P2：即使影子资产的补录记录已经存在（历史遗留），另一空间组装仍被闸门拦住。
    #[test]
    fn shadow_asset_assembly_stays_gated_even_with_an_existing_supplement() {
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        let mut shadow = legacy_asset("comp-x-shadow", "1.0.0");
        shadow.rel_path = "components/comp-x".into();
        catalog.register(shadow).unwrap();
        // 补录记录已在库里（模拟补录守卫上线前写入的记录）
        market.legacy_supplements.insert(
            "comp-x-shadow".into(),
            legacy_supplement("comp-x-shadow", D, "bld-1"),
        );
        // 另一空间组装：跨空间无授权 → 拒绝
        let err = assembly_plan(OTHER, &["comp-x-shadow"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_GRANT), "{err}");
        // 属主空间自身组装仍须过「受控 / 已验证」判定（require_verified）
        let err = assembly_plan(SPACE, &["comp-x-shadow"])
            .build_deployment_in_market(&catalog, &market, true, 9_000)
            .unwrap_err();
        assert!(err.to_string().contains("验证"), "{err}");
    }

    /// M-1 / 探针 P3：摘要目标授权只覆盖签发空间自己的版本；同组织另一空间后来登记的
    /// 同摘要版本不得被前一空间的授权套用。
    #[test]
    fn digest_grant_only_covers_versions_owned_by_the_issuing_space() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        market
            .register_grant(GrantRecord {
                grant_id: "g-d".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                grantee_spaces: vec!["proj-c".into()],
                target: GrantTarget::Digest { artifact_digest: D.into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        // 之后同组织另一空间登记同摘要的新版本
        market
            .register_version(&AssetCatalog::default(), version_in(ORG, OTHER, "comp-b", "2.0.0", ComponentCategory::Business, D))
            .unwrap();
        market.versions.get_mut(&version_key("comp-b", "2.0.0")).unwrap().status =
            VersionStatus::Controlled;

        let mut input = consumption("u-1", "comp-b", "2.0.0", D);
        input.consumer_space_id = "proj-c".into();
        input.grant_id = Some("g-d".into());
        let err = market.consume(input).unwrap_err();
        assert!(err.contains("g-d") && err.contains(OTHER), "{err}");

        // 组装面同口径
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-b", "2.0.0")).unwrap();
        let err = assembly_plan("proj-c", &["comp-b"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().contains("g-d"), "{err}");
    }

    /// M-2 / 探针 P4：授权组织必须等于版本组织；外组织授权不得放行组装（与 MarketConsume 同口径）。
    #[test]
    fn assembly_rejects_grants_of_another_organization() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        market.grants.insert(
            "g-x".into(),
            GrantRecord {
                grant_id: "g-x".into(),
                organization: "beta".into(),
                space_id: SPACE.into(),
                grantee_spaces: vec!["proj-b".into()],
                target: GrantTarget::Version { component_id: "comp-a".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            },
        );
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        let err = assembly_plan("proj-b", &["comp-a"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("beta") && msg.contains(ORG), "{msg}");
        assert!(msg.contains("g-x"), "{msg}");

        // P4b：同一对组合走 MarketConsume 同样被拒
        let mut input = consumption("u-1", "comp-a", "1.0.0", D);
        input.consumer_space_id = "proj-b".into();
        input.grant_id = Some("g-x".into());
        assert!(market.consume(input).is_err());
    }

    /// M-3 / 探针 P5：属主空间消费携带的授权 ID 须与跨空间分支同样校验（组织 / 覆盖 / 有效期）。
    #[test]
    fn owner_space_consumption_with_grant_id_is_validated_like_cross_space() {
        let fx = fixture();
        let mut market = MarketStore::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        controlled_version(&fx, &mut market, "comp-b", "1.0.0", D);
        market.register_grant(grant("g-other", OTHER, "comp-b", "1.0.0", 100_000)).unwrap();

        // 授权不覆盖该版本：拒绝并点名授权 ID
        let mut input = consumption("u-1", "comp-a", "1.0.0", D);
        input.consumer_space_id = SPACE.into();
        input.grant_id = Some("g-other".into());
        let err = market.consume(input).unwrap_err();
        assert!(err.contains("g-other"), "{err}");

        // 跨组织授权：拒绝
        market.grants.insert(
            "g-beta".into(),
            GrantRecord {
                grant_id: "g-beta".into(),
                organization: "beta".into(),
                space_id: SPACE.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "comp-a".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            },
        );
        let mut input = consumption("u-2", "comp-a", "1.0.0", D);
        input.consumer_space_id = SPACE.into();
        input.grant_id = Some("g-beta".into());
        let err = market.consume(input).unwrap_err();
        assert!(err.contains("g-beta"), "{err}");

        // 过期授权：拒绝
        market.register_grant(grant("g-exp", SPACE, "comp-a", "1.0.0", 8_000)).unwrap();
        let mut input = consumption("u-3", "comp-a", "1.0.0", D);
        input.consumer_space_id = SPACE.into();
        input.grant_id = Some("g-exp".into());
        input.at_ms = 8_001;
        let err = market.consume(input).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(market.usages.is_empty(), "被拒的属主空间消费不得落使用记录");
    }

    /// M-4：已存在补录时拒绝再次补录（点名既有组织 / 空间 / 摘要）；逐字段相同的重放视为幂等。
    #[test]
    fn legacy_supplement_cannot_be_overwritten_but_identical_resubmission_is_idempotent() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        market.supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-a", D, "bld-1")).unwrap();

        // 逐字段相同（补录人 / 时刻不同不算内容差异）：幂等重放，返回既有记录
        let mut same = legacy_supplement("comp-a", D, "bld-1");
        same.by = "bob".into();
        same.at_ms = 9_000;
        let stored = market.supplement_legacy(&fx.builds, &catalog, same).unwrap();
        assert_eq!(stored.by, "alice");
        assert_eq!(stored.at_ms, 6_000);

        // 内容不同（许可证）：拒绝并点名既有（组织, 空间, 摘要）
        let mut changed = legacy_supplement("comp-a", D, "bld-1");
        changed.license.license_id = "proprietary".into();
        let err = market.supplement_legacy(&fx.builds, &catalog, changed).unwrap_err();
        assert!(err.contains(ORG) && err.contains(SPACE) && err.contains(D), "{err}");
        assert_eq!(market.legacy_supplements["comp-a"].license.license_id, "lic-apache-2");
    }

    /// M-7：晋升时解析依赖携带的授权 ID（存在 / 同组织 / 覆盖该依赖 / 未过期）。
    #[test]
    fn promotion_resolves_dependency_grants() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut dep_version = version("comp-a", "1.0.0", ComponentCategory::Business, D);
        dep_version.dependencies = vec![DependencyRef {
            category: ComponentCategory::Dataset,
            component_id: "ds-1".into(),
            version: "1.0.0".into(),
            grant_id: Some("g-ghost".into()),
        }];
        market.register_version(&AssetCatalog::default(), dep_version).unwrap();
        market
            .supplement_version(&fx.builds, "comp-a", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();

        // 授权不存在：拒绝并点名依赖与授权 ID
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap_err();
        assert!(err.contains("g-ghost") && err.contains("ds-1"), "{err}");
        assert_eq!(market.version("comp-a", "1.0.0").unwrap().status, VersionStatus::Draft);

        // 授权存在但覆盖别的构件：拒绝
        market.register_version(&AssetCatalog::default(), version("ds-2", "1.0.0", ComponentCategory::Dataset, D2)).unwrap();
        market.register_grant(grant("g-ghost", OTHER, "ds-2", "1.0.0", 100_000)).unwrap();
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap_err();
        assert!(err.contains("g-ghost") && err.contains("ds-1"), "{err}");

        // 授权覆盖该依赖版本但在晋升时刻已过期：拒绝
        // （m-6 夹具：依赖 ds-1 属同组织另一空间 OTHER，授权由其属主空间签发给晋升版本所在空间 SPACE）
        market
            .register_version(&AssetCatalog::default(), version_in(ORG, OTHER, "ds-1", "1.0.0", ComponentCategory::Dataset, D2))
            .unwrap();
        market
            .register_grant(GrantRecord {
                grant_id: "g-ds".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "ds-1".into(), version: "1.0.0".into() },
                valid_until_ms: 6_000,
                granted_by: "alice".into(),
                at_ms: 5_000,
            })
            .unwrap();
        let mut expired_dep = market.version("comp-a", "1.0.0").unwrap().clone();
        expired_dep.dependencies[0].grant_id = Some("g-ds".into());
        market.versions.insert(version_key("comp-a", "1.0.0"), expired_dep);
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.contains("g-ds") && err.contains("ds-1"), "{err}");

        // 摘要目标授权，但签发空间（SPACE）不是依赖版本 ds-1 的属主空间（OTHER）：拒绝并点名授权与依赖
        // （m-6 收紧后 `grant_matches` 先查签发空间，这条命中的是签发空间分支，不是目标覆盖分支；
        //   目标覆盖分支见下一条）
        market
            .register_grant(GrantRecord {
                target: GrantTarget::Digest { artifact_digest: D.into() },
                ..grant("g-dig", OTHER, "ds-1", "1.0.0", 100_000)
            })
            .unwrap();
        let mut digest_dep = market.version("comp-a", "1.0.0").unwrap().clone();
        digest_dep.dependencies[0].grant_id = Some("g-dig".into());
        market.versions.insert(version_key("comp-a", "1.0.0"), digest_dep);
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap_err();
        assert!(err.contains("g-dig") && err.contains("ds-1"), "{err}");
        assert!(err.contains("签发空间"), "{err}");

        // 签发空间 = 依赖版本属主空间、被授权空间含晋升版本所在空间，但授权摘要与依赖版本摘要不符：
        // 拒绝并点名授权、依赖与「不匹配」（依赖路径上的目标覆盖分支）
        market
            .register_version(
                &AssetCatalog::default(),
                version_in(ORG, OTHER, "ds-3", "1.0.0", ComponentCategory::Dataset, "sha256:artifact-c"),
            )
            .unwrap();
        market
            .register_grant(GrantRecord {
                grant_id: "g-dig2".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Digest { artifact_digest: "sha256:artifact-c".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        let mut mismatch_dep = market.version("comp-a", "1.0.0").unwrap().clone();
        mismatch_dep.dependencies[0].grant_id = Some("g-dig2".into());
        market.versions.insert(version_key("comp-a", "1.0.0"), mismatch_dep);
        let err = market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap_err();
        assert!(err.contains("g-dig2") && err.contains("ds-1") && err.contains("不匹配"), "{err}");
        assert_eq!(market.version("comp-a", "1.0.0").unwrap().status, VersionStatus::Draft);

        // 授权有效、签发空间 = 依赖版本属主空间、被授权空间含晋升版本所在空间：晋升通过
        market
            .register_grant(GrantRecord {
                grant_id: "g-ds2".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "ds-1".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        let mut fixed = market.version("comp-a", "1.0.0").unwrap().clone();
        fixed.dependencies[0].grant_id = Some("g-ds2".into());
        market.versions.insert(version_key("comp-a", "1.0.0"), fixed);
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
            .unwrap();
    }

    /// M-8 + I-1′：同一构件 ID 的版本不得被另一组织、也不得被同组织的另一空间抢注——
    /// 同一 `component_id` 的全部记录必须同属一个（组织, 空间）；同属主的多个版本仍并存。
    #[test]
    fn version_keys_cannot_be_claimed_across_organizations_or_spaces() {
        let mut market = MarketStore::default();
        market.register_version(&AssetCatalog::default(), version("comp-a", "1.0.0", ComponentCategory::Business, D)).unwrap();
        let err = market
            .register_version(&AssetCatalog::default(), version_in("beta", "proj-b", "comp-a", "2.0.0", ComponentCategory::Business, D2))
            .unwrap_err();
        assert!(err.contains("alpha") && err.contains("beta"), "{err}");
        assert_eq!(market.versions_of("comp-a").len(), 1);

        // I-1′ 同组织变体（Q1g1）：同组织另一空间同样拒绝，点名两边的空间
        let err = market
            .register_version(&AssetCatalog::default(), version_in(ORG, OTHER, "comp-a", "2.0.0", ComponentCategory::Business, D2))
            .unwrap_err();
        assert!(err.contains(SPACE) && err.contains(OTHER), "{err}");
        assert_eq!(market.versions_of("comp-a").len(), 1, "被拒的版本不得入库");

        // 同属主的多个版本仍并存
        market.register_version(&AssetCatalog::default(), version("comp-a", "2.0.0", ComponentCategory::Business, D2)).unwrap();
        assert_eq!(market.versions_of("comp-a").len(), 2, "同属主同 ID 多版本并存");
    }

    /// I-1 / 探针 P2：影子资产（共享目录与另一条资产记录相同）不得补录，点名冲突的资产 ID 与路径。
    #[test]
    fn shadow_asset_supplement_is_rejected_naming_the_conflicting_record() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-x", "1.0.0")).unwrap();
        let mut shadow = legacy_asset("comp-x-shadow", "1.0.0");
        shadow.rel_path = "components/comp-x".into();
        catalog.register(shadow).unwrap();

        let err = market
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-x-shadow", D, "bld-1"))
            .unwrap_err();
        assert!(err.contains("comp-x-shadow"), "{err}");
        assert!(err.contains("comp-x") && err.contains("components/comp-x"), "{err}");
        assert!(market.legacy_supplements.is_empty(), "被拒的补录不得入库");

        // 目录不冲突的资产照常补录（`AssetCatalog::register` 已在登记侧拒掉空段 / `.` 段与
        // 大写段，判定侧的规范化只是防御）
        catalog.register(legacy_asset("comp-y", "1.0.0")).unwrap();
        assert!(market
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-y", D, "bld-1"))
            .is_ok());
    }

    /// M-6：组装式复用落使用记录（纯校验 → 幂等落账）；闸门不通过时不产出记录。
    #[test]
    fn assembly_consumption_produces_deterministic_usages_and_append_is_idempotent() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        catalog.promote("comp-a").unwrap();
        market.register_grant(grant("g-1", OTHER, "comp-a", "1.0.0", 100_000)).unwrap();
        let ids = vec!["comp-a".to_string()];

        // 跨空间：选中有效授权；纯校验不写
        let usages = market.assembly_consumption(&catalog, OTHER, "app-1", &ids, "bob", 9_000).unwrap();
        assert_eq!(usages.len(), 1);
        let usage = &usages[0];
        assert_eq!(usage.usage_id, assembly_usage_id("app-1", OTHER, "comp-a", "1.0.0", D, 9_000));
        assert!(usage.usage_id.starts_with("asm-") && usage.usage_id.len() == 36, "{}", usage.usage_id);
        assert_eq!(usage.grant_id.as_deref(), Some("g-1"));
        assert!(usage.executable && usage.blueprint_id.is_empty() && usage.release_id.is_empty());
        assert_eq!(usage.artifact_digest, D);
        assert!(market.usages.is_empty(), "assembly_consumption 是纯校验，不得写");

        // 落账按 usage_id 幂等
        market.append_usages(usages.clone()).unwrap();
        market.append_usages(usages.clone()).unwrap();
        assert_eq!(market.usages.len(), 1);
        let affected = market.affected("comp-a", "1.0.0");
        assert_eq!(affected.projects, vec!["app-1".to_string()]);
        assert_eq!(market.grant_status("g-1", 9_000).unwrap().usages.len(), 1);

        // 属主空间自用：不带授权
        let own = market.assembly_consumption(&catalog, SPACE, "app-2", &ids, "alice", 9_100).unwrap();
        assert_eq!(own[0].grant_id, None);
        assert_eq!(own[0].organization, ORG);

        // 记录自身结构校验：空摘要被拒
        let mut broken = usages[0].clone();
        broken.usage_id = "asm-broken".into();
        broken.artifact_digest = String::new();
        assert!(market.append_usages(vec![broken]).is_err());

        // 闸门：跨空间无授权 / 草稿版本 / 已撤回 → 拒绝
        assert!(market.assembly_consumption(&catalog, "proj-c", "app-3", &ids, "bob", 9_200).is_err());
        // F-1：版本分支的「已验证」由版本状态判定——受控版本不再要求资产记录已晋升（否则任何
        // 有市场版本的构件 ID 都无法正式组装）；草稿版本仍被 unverified-version 拒。
        let mut unverified = catalog.clone();
        unverified.assets.get_mut("comp-a").unwrap().shared_verified = false;
        assert!(market
            .assembly_consumption(&unverified, SPACE, "app-4", &ids, "alice", 9_200)
            .is_ok());
        let mut draft = market.clone();
        draft.versions.get_mut(&version_key("comp-a", "1.0.0")).unwrap().status = VersionStatus::Draft;
        let err = draft
            .assembly_consumption(&unverified, SPACE, "app-4", &ids, "alice", 9_200)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_UNVERIFIED), "{err}");
        market.revoke_version("comp-a", "1.0.0", "缺陷", "alice", 9_300).unwrap();
        assert!(market.assembly_consumption(&catalog, SPACE, "app-5", &ids, "alice", 9_400).is_err());
    }

    /// M-6：组装使用记录的 WAL 重放只调 `append_usages`——按使用 ID 幂等，且不因事后撤回 /
    /// 授权过期而失败。
    #[test]
    fn assembly_usage_replay_is_idempotent_and_does_not_reevaluate_gates() {
        use crate::wal::{FactoryStateSnapshot, FactoryWalOp};

        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        catalog.promote("comp-a").unwrap();
        market.register_grant(grant("g-1", OTHER, "comp-a", "1.0.0", 100_000)).unwrap();
        let usages = market
            .assembly_consumption(&catalog, OTHER, "app-1", &["comp-a".to_string()], "bob", 9_000)
            .unwrap();
        let op = FactoryWalOp::MarketAssemblyConsume { usages: usages.clone() };

        // 序列化往返稳定
        let json = serde_json::to_string(&op).unwrap();
        let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
        assert_eq!(format!("{back:?}"), format!("{op:?}"));

        let mut snap = FactoryStateSnapshot::default();
        snap.assets = catalog.clone();
        snap.market = market.clone();
        snap.apply(&op).unwrap();
        snap.apply(&op).unwrap();
        assert_eq!(snap.market.usages.len(), 1);

        // 事后撤回 + 授权过期：重放同一行仍然成功
        let mut later = FactoryStateSnapshot::default();
        later.assets = catalog.clone();
        later.market = market.clone();
        later.market.revoke_version("comp-a", "1.0.0", "缺陷", "alice", 9_500).unwrap();
        later.apply(&op).expect("重放不得因事后撤回而失败");
        assert_eq!(later.market.usages.len(), 1);
    }

    // —— 修复轮 2（I-1′ / m-1..m-7）回归 ——

    /// I-1′（探针 Q1 最小形态）：已补录 + 已晋升的旧资产 ID 不得被另一（组织, 空间）登记
    /// 市场版本——否则版本分支会整体绕过补录的跨空间授权闸门，并把属主空间锁在自己资产之外。
    /// 同组织跨空间（Q1g1）同样拒绝；旁路空间仍被 `market-grant` 拦住；属主空间仍能组装自己的资产。
    #[test]
    fn component_id_ownership_is_bound_across_market_versions_and_legacy_supplements() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-x", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-x", D, "bld-1"))
            .unwrap();
        market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "comp-x", "alice", 6_500)
            .unwrap();
        assert!(catalog.assets["comp-x"].shared_verified);

        // 旁路组织 beta / 空间 s-b 登记同 ID 版本：拒绝，点名既有补录的（组织, 空间, 摘要）
        let err = market
            .register_version(&catalog, version_in("beta", "s-b", "comp-x", "1.0.0", ComponentCategory::Business, D2))
            .unwrap_err();
        assert!(err.contains("comp-x"), "{err}");
        assert!(
            err.contains(ORG) && err.contains(SPACE) && err.contains(D),
            "须点名既有补录的组织 / 空间 / 摘要: {err}"
        );
        assert!(market.versions_of("comp-x").is_empty(), "被拒的版本不得入库");

        // 同组织跨空间（Q1g1）：同样拒绝
        let err = market
            .register_version(&catalog, version_in(ORG, OTHER, "comp-x", "1.0.0", ComponentCategory::Business, D2))
            .unwrap_err();
        assert!(err.contains(ORG) && err.contains(OTHER), "{err}");
        assert!(market.versions_of("comp-x").is_empty(), "被拒的版本不得入库");

        // s-b 组装仍被 market-grant 拦住（补录授权闸门未被绕过）
        let err = assembly_plan("s-b", &["comp-x"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_GRANT), "{err}");

        // 属主空间 s-a 仍能组装自己的资产
        assert!(assembly_plan(SPACE, &["comp-x"])
            .build_deployment_in_market(&catalog, &market, true, 9_000)
            .is_ok());
    }

    /// I-1′ 判定面纵深防御：版本分支必须回看补录（属主一致）与资产记录自身的 `space_id`（m-1）。
    #[test]
    fn version_branch_rechecks_supplement_and_asset_record_ownership() {
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        // m-1 / 探针 Q6：资产记录 comp-w 归属 s-a，市场版本 comp-w@1.0.0 属 s-b（既有不一致数据）
        let mut asset = legacy_asset("comp-w", "1.0.0");
        asset.space_id = "s-a".into();
        catalog.register(asset).unwrap();
        market.versions.insert(
            version_key("comp-w", "1.0.0"),
            version_in(ORG, "s-b", "comp-w", "1.0.0", ComponentCategory::Business, D),
        );
        let err = assembly_plan("s-b", &["comp-w"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("s-a") && msg.contains("s-b"), "须点名资产归属空间与版本属主空间: {msg}");

        // I-1′：补录属主与版本属主不一致 → 拒绝并点名两者
        let mut catalog2 = AssetCatalog::default();
        catalog2.register(legacy_asset("comp-y", "1.0.0")).unwrap();
        market.legacy_supplements.insert(
            "comp-y".into(),
            LegacySupplement {
                organization: "beta".into(),
                space_id: "s-b".into(),
                ..legacy_supplement("comp-y", D, "bld-1")
            },
        );
        market.versions.insert(
            version_key("comp-y", "1.0.0"),
            version_in(ORG, SPACE, "comp-y", "1.0.0", ComponentCategory::Business, D),
        );
        let err = assembly_plan(SPACE, &["comp-y"])
            .build_deployment_in_market(&catalog2, &market, false, 9_000)
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("beta") && msg.contains(ORG) && msg.contains("s-b") && msg.contains(SPACE),
            "须点名补录与版本两者的组织 / 空间: {msg}"
        );
    }

    /// m-2：影子资产守卫扩到判定面——补录之后才登记的同目录资产记录（TOCTOU）同样拦住组装与晋升。
    #[test]
    fn shadow_asset_guard_also_applies_at_resolution_and_promotion_time() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-victim", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("comp-victim", D, "bld-1"))
            .unwrap();
        // 补录之后才登记的别名资产：共享目录与 comp-victim 相同
        let mut alias = legacy_asset("comp-evil", "1.0.0");
        alias.rel_path = "components/comp-victim".into();
        catalog.register(alias).unwrap();

        let err = assembly_plan(SPACE, &["comp-victim"])
            .build_deployment_in_market(&catalog, &market, false, 9_000)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("comp-evil") && msg.contains("components/comp-victim"), "{msg}");

        let err = market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "comp-victim", "alice", 9_000)
            .unwrap_err();
        assert!(err.contains("comp-evil"), "{err}");
        assert!(!catalog.assets["comp-victim"].shared_verified, "被拒的晋升不得改状态");
    }

    /// m-3：遗留补录摘要可显式签发授权（4.06 跨空间复用）；签发空间须等于补录属主空间；
    /// 过期后新组装被 `grant-expired` 拒。
    #[test]
    fn digest_grants_can_cover_legacy_supplement_digests() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("legacy-x", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, &catalog, legacy_supplement("legacy-x", D, "bld-1"))
            .unwrap();
        market
            .promote_legacy_asset(&mut catalog, &fx.builds, &fx.designs, &fx.reqs, "legacy-x", "alice", 6_500)
            .unwrap();

        // 签发空间不是补录属主空间：拒绝
        assert!(market
            .register_grant(GrantRecord {
                grant_id: "g-foreign".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec!["proj-c".into()],
                target: GrantTarget::Digest { artifact_digest: D.into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .is_err());

        // 补录属主空间签发摘要授权给 proj-c：登记成功
        market
            .register_grant(GrantRecord {
                grant_id: "g-legacy".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                grantee_spaces: vec!["proj-c".into()],
                target: GrantTarget::Digest { artifact_digest: D.into() },
                valid_until_ms: 9_500,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();

        // proj-c 组装成功并落使用记录（带 grant_id）
        let usages = market
            .assembly_consumption(&catalog, "proj-c", "app-1", &["legacy-x".to_string()], "bob", 9_000)
            .unwrap();
        assert_eq!(usages[0].grant_id.as_deref(), Some("g-legacy"));
        market.append_usages(usages).unwrap();
        assert_eq!(market.grant_status("g-legacy", 9_000).unwrap().usages.len(), 1);

        // 授权过期后：新组装被 grant-expired 拒，点名授权 ID
        let err = market
            .assembly_consumption(&catalog, "proj-c", "app-2", &["legacy-x".to_string()], "bob", 9_501)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.contains("g-legacy"), "{err}");
    }

    /// m-4：使用记录幂等键含消费方空间——同毫秒、同 app / 构件 / 版本 / 摘要的两个空间各落一条。
    #[test]
    fn assembly_usage_ids_separate_consumer_spaces() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        controlled_version(&fx, &mut market, "comp-a", "1.0.0", D);
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        catalog.promote("comp-a").unwrap();
        market.register_grant(grant("g-1", OTHER, "comp-a", "1.0.0", 100_000)).unwrap();
        market.register_grant(grant("g-2", "proj-c", "comp-a", "1.0.0", 100_000)).unwrap();

        let ids = vec!["comp-a".to_string()];
        let from_b = market.assembly_consumption(&catalog, OTHER, "app-1", &ids, "bob", 9_000).unwrap();
        let from_c = market.assembly_consumption(&catalog, "proj-c", "app-1", &ids, "bob", 9_000).unwrap();
        assert_ne!(from_b[0].usage_id, from_c[0].usage_id, "幂等键须含消费方空间");
        market.append_usages(from_b).unwrap();
        market.append_usages(from_c).unwrap();
        assert_eq!(market.usages.len(), 2, "两个空间各落一条使用记录");
        assert_eq!(market.affected("comp-a", "1.0.0").usages.len(), 2);
    }

    /// m-6：晋升解析依赖授权时校验依赖版本（已登记 / 未撤回 / 同组织）与授权的签发 / 被授权空间。
    #[test]
    fn promotion_dependency_grants_must_match_owner_and_grantee_spaces() {
        let fx = fixture();
        let mut market = MarketStore::default();
        // 依赖 ds-1 属同组织另一空间 OTHER
        market
            .register_version(&AssetCatalog::default(), version_in(ORG, OTHER, "ds-1", "1.0.0", ComponentCategory::Dataset, D2))
            .unwrap();
        let mut dep_version = version("comp-a", "1.0.0", ComponentCategory::Business, D);
        dep_version.dependencies = vec![DependencyRef {
            category: ComponentCategory::Dataset,
            component_id: "ds-1".into(),
            version: "1.0.0".into(),
            grant_id: Some("g-ds".into()),
        }];
        market.register_version(&AssetCatalog::default(), dep_version).unwrap();
        market
            .supplement_version(&fx.builds, "comp-a", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();

        fn set_dep(market: &mut MarketStore, component_id: &str, grant_id: &str) {
            let mut stored = market.version("comp-a", "1.0.0").unwrap().clone();
            stored.dependencies = vec![DependencyRef {
                category: ComponentCategory::Dataset,
                component_id: component_id.into(),
                version: "1.0.0".into(),
                grant_id: Some(grant_id.into()),
            }];
            market.versions.insert(version_key("comp-a", "1.0.0"), stored);
        }
        let promote = |market: &mut MarketStore| {
            market.promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-a", "1.0.0", "alice", 6_500)
        };

        // 授权不存在：点名依赖与授权 ID
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("g-ds") && err.contains("ds-1"), "{err}");

        // 被授权空间不含晋升版本所在空间（OTHER 签发给 proj-c）
        market
            .register_grant(GrantRecord {
                grant_id: "g-ds".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec!["proj-c".into()],
                target: GrantTarget::Version { component_id: "ds-1".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("g-ds") && err.contains("ds-1") && err.contains(SPACE), "{err}");

        // 签发空间不是依赖版本的属主空间（直接入库：登记侧已挡，晋升侧纵深防御）
        market.grants.insert(
            "g-wrong-issuer".into(),
            GrantRecord {
                grant_id: "g-wrong-issuer".into(),
                organization: ORG.into(),
                space_id: SPACE.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "ds-1".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            },
        );
        set_dep(&mut market, "ds-1", "g-wrong-issuer");
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("g-wrong-issuer") && err.contains("ds-1"), "{err}");

        // 依赖版本未登记
        set_dep(&mut market, "ds-missing", "g-ds");
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("ds-missing") && err.contains("g-ds"), "{err}");

        // 依赖版本属于另一组织
        market
            .register_version(&AssetCatalog::default(), version_in("beta", "s-x", "ds-foreign", "1.0.0", ComponentCategory::Dataset, D2))
            .unwrap();
        set_dep(&mut market, "ds-foreign", "g-ds");
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("ds-foreign") && err.contains("g-ds") && err.contains("beta"), "{err}");

        // 依赖版本已撤回
        market
            .register_version(&AssetCatalog::default(), version_in(ORG, OTHER, "ds-rev", "1.0.0", ComponentCategory::Dataset, D2))
            .unwrap();
        market
            .register_grant(GrantRecord {
                grant_id: "g-rev".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "ds-rev".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        market.revoke_version("ds-rev", "1.0.0", "缺陷", "alice", 7_100).unwrap();
        set_dep(&mut market, "ds-rev", "g-rev");
        let err = promote(&mut market).unwrap_err();
        assert!(err.contains("ds-rev") && err.contains("g-rev"), "{err}");

        // 签发空间 = 依赖版本属主空间、被授权空间含晋升版本所在空间、未过期：晋升通过
        market
            .register_grant(GrantRecord {
                grant_id: "g-ok".into(),
                organization: ORG.into(),
                space_id: OTHER.into(),
                grantee_spaces: vec![SPACE.into()],
                target: GrantTarget::Version { component_id: "ds-1".into(), version: "1.0.0".into() },
                valid_until_ms: 100_000,
                granted_by: "alice".into(),
                at_ms: 7_000,
            })
            .unwrap();
        set_dep(&mut market, "ds-1", "g-ok");
        promote(&mut market).unwrap();
        assert_eq!(market.version("comp-a", "1.0.0").unwrap().status, VersionStatus::Controlled);
    }

    /// m-7：蓝图前置检查只有一份实现——`assembly_consumption` 与 `build_deployment` 对同一批
    /// 前置失败给出同样的拒绝（资产不存在 / 非构件 / 重复引用，含判定顺序）。
    /// F-1：市场感知路径的蓝图前置不再要求资产记录已晋升（`require_verified = false`），
    /// 「未验证」改由 `resolve_component` 遗留分支判定——两条路径对未晋升遗留资产的拒绝文案仍逐字相同。
    #[test]
    fn assembly_consumption_shares_the_blueprint_precheck_with_build_deployment() {
        let market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-a", "1.0.0")).unwrap();
        // F-1 夹具：让循环里的前置失败只来自前置本身（未晋升资产在 `build_deployment(true)` 下
        // 会被「未验证」抢先，判定顺序与市场路径不再可比）
        catalog.promote("comp-a").unwrap();
        let mut dataset = legacy_asset("ds-1", "1.0.0");
        dataset.kind = AssetKind::Dataset;
        catalog.register(dataset).unwrap();

        for ids in [
            vec!["nope"],
            vec!["nope", "nope"],
            vec!["ds-1"],
            vec!["comp-a", "comp-a"],
        ] {
            let owned: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
            let from_plan = assembly_plan(SPACE, &ids)
                .build_deployment(&catalog, true)
                .unwrap_err()
                .to_string();
            let from_market = market
                .assembly_consumption(&catalog, SPACE, "app-1", &owned, "alice", 9_000)
                .unwrap_err();
            assert_eq!(from_market, from_plan, "{ids:?}");
        }

        // 未晋升的遗留资产：市场路径由 `resolve_component` 遗留分支拒，文案与 05 既有路径逐字相同
        let mut unverified = catalog.clone();
        unverified.assets.get_mut("comp-a").unwrap().shared_verified = false;
        let from_plan = assembly_plan(SPACE, &["comp-a"])
            .build_deployment(&unverified, true)
            .unwrap_err()
            .to_string();
        let from_market = market
            .assembly_consumption(&unverified, SPACE, "app-1", &["comp-a".to_string()], "alice", 9_000)
            .unwrap_err();
        assert_eq!(from_market, from_plan);
        assert!(from_market.contains("尚未通过总厂「组件集成及共享」验证"), "{from_market}");
    }

    /// I-2：资产记录登记（`AssetRegister` 这第三条写路径）也受「构件 ID 属主唯一」约束——
    /// 该 ID 已有市场版本或旧资产补录时，记录必须声明属主空间且与之一致；无既有记录时先到先得
    /// （05 既有语义不变）。校验不写：被拒的记录不得进目录。
    #[test]
    fn asset_registration_is_gated_on_component_id_ownership() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let catalog = AssetCatalog::default();

        // 无既有记录：放行（先到先得）
        assert!(market
            .check_asset_registration(&catalog, &legacy_asset("comp-free", "1.0.0"))
            .is_ok());

        // 已有市场版本（alpha / proj-a）：带其它空间 → 拒绝，点名属主与自称空间
        market
            .register_version(&catalog, version("comp-d", "1.0.0", ComponentCategory::Business, D))
            .unwrap();
        let mut foreign = legacy_asset("comp-d", "1.0.0");
        foreign.space_id = OTHER.into();
        let err = market.check_asset_registration(&catalog, &foreign).unwrap_err();
        assert!(
            err.contains("comp-d") && err.contains(ORG) && err.contains(SPACE) && err.contains(OTHER),
            "{err}"
        );

        // 空空间 → 拒绝，点名属主（组织, 空间）
        let blank = legacy_asset("comp-d", "1.0.0");
        let err = market.check_asset_registration(&catalog, &blank).unwrap_err();
        assert!(err.contains("comp-d") && err.contains(ORG) && err.contains(SPACE), "{err}");

        // 属主空间自己登记：放行；校验不写
        let mut own = legacy_asset("comp-d", "1.0.0");
        own.space_id = SPACE.into();
        assert!(market.check_asset_registration(&catalog, &own).is_ok());
        assert!(catalog.assets.is_empty(), "校验不得写目录");

        // 已有旧资产补录（alpha / proj-a）：同样约束
        let mut catalog2 = AssetCatalog::default();
        catalog2.register(legacy_asset("comp-s", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, &catalog2, legacy_supplement("comp-s", D, "bld-1"))
            .unwrap();
        let mut foreign = legacy_asset("comp-s", "1.0.0");
        foreign.space_id = OTHER.into();
        let err = market.check_asset_registration(&catalog2, &foreign).unwrap_err();
        assert!(
            err.contains("comp-s") && err.contains(ORG) && err.contains(SPACE) && err.contains(OTHER),
            "{err}"
        );
        let blank = legacy_asset("comp-s", "1.0.0");
        let err = market.check_asset_registration(&catalog2, &blank).unwrap_err();
        assert!(err.contains("comp-s") && err.contains(ORG) && err.contains(SPACE), "{err}");
        let mut own = legacy_asset("comp-s", "1.0.0");
        own.space_id = SPACE.into();
        assert!(market.check_asset_registration(&catalog2, &own).is_ok());

        // 既有记录本身不一致（闸门上线前写入的数据）：报错点名两边的（组织, 空间），不猜属主
        let mut market2 = MarketStore::default();
        let mut catalog3 = AssetCatalog::default();
        catalog3.register(legacy_asset("comp-i", "1.0.0")).unwrap();
        market2
            .supplement_legacy(&fx.builds, &catalog3, legacy_supplement("comp-i", D, "bld-1"))
            .unwrap();
        market2.versions.insert(
            version_key("comp-i", "1.0.0"),
            version_in(ORG, OTHER, "comp-i", "1.0.0", ComponentCategory::Business, D),
        );
        let mut own = legacy_asset("comp-i", "1.0.0");
        own.space_id = SPACE.into();
        let err = market2.check_asset_registration(&catalog3, &own).unwrap_err();
        assert!(err.contains("comp-i") && err.contains(SPACE) && err.contains(OTHER), "{err}");
    }

    /// n-7：登记时拒绝指向另一条资产记录共享目录的别名资产（复用 `shadow_conflict` 的规范化口径：
    /// 逐段比较、忽略空段与 `.` 段、大小写敏感），点名冲突资产 ID 与路径；被指向的资产记录不受影响。
    /// 补录时点与判定面的既有守卫保留（纵深）。
    #[test]
    fn asset_registration_rejects_directory_aliases() {
        let market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        catalog.register(legacy_asset("comp-victim", "1.0.0")).unwrap();

        // 同目录（含空段 / `.` 段写法）：拒绝，点名冲突资产 ID 与路径
        let mut alias = legacy_asset("comp-evil", "1.0.0");
        alias.rel_path = "components//./comp-victim".into();
        let err = market.check_asset_registration(&catalog, &alias).unwrap_err();
        assert!(
            err.contains("comp-evil") && err.contains("comp-victim") && err.contains("components//./comp-victim"),
            "{err}"
        );

        // 大小写不同不算同一目录（与登记侧 `is_safe_rel_path` 同口径）：放行
        let mut upper = legacy_asset("comp-upper", "1.0.0");
        upper.rel_path = "components/Comp-Victim".into();
        assert!(market.check_asset_registration(&catalog, &upper).is_ok());

        // 自己的目录（无冲突）与同 ID 记录：放行
        assert!(market
            .check_asset_registration(&catalog, &legacy_asset("comp-other", "1.0.0"))
            .is_ok());
        assert!(market
            .check_asset_registration(&catalog, &legacy_asset("comp-victim", "1.0.0"))
            .is_ok());
        assert_eq!(catalog.assets.len(), 1, "校验不得写目录");
    }

    /// F-1（修复轮 4）：市场感知路径的「已验证」由 `resolve_component` 单点判定——受控市场版本
    /// 满足正式产线的验证要求（资产记录的 `shared_verified` 全仓只有 `promote_legacy_asset`
    /// 置真，而 daemon 又拒绝为已有市场版本的 ID 做旧资产补录）；草稿版本仍被 `unverified-version`
    /// 拒、已撤回仍被 `version-revoked` 拒、遗留资产未晋升仍被既有文案拒；`require_verified = false`
    /// 的预览行为不变（只产清单、不落使用记录）。
    #[test]
    fn controlled_market_version_satisfies_assembly_verification() {
        let fx = fixture();
        let mut market = MarketStore::default();
        let mut catalog = AssetCatalog::default();
        // 属主空间登记的资产记录（入库一律未晋升）
        let mut asset = legacy_asset("comp-f1", "1.0.0");
        asset.space_id = SPACE.into();
        catalog.register(asset).unwrap();
        market
            .register_version(&catalog, version("comp-f1", "1.0.0", ComponentCategory::Business, D))
            .unwrap();
        market
            .supplement_version(&fx.builds, "comp-f1", "1.0.0", license(), source(), quality_of("bld-1"), "alice", 6_000)
            .unwrap();
        let ids = vec!["comp-f1".to_string()];

        // 草稿版本：正式产线被 unverified-version 拒（两条市场感知路径同口径）
        let err = assembly_plan(SPACE, &["comp-f1"])
            .build_deployment_in_market(&catalog, &market, true, 8_000)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_UNVERIFIED), "{err}");
        assert!(err.to_string().contains("comp-f1@1.0.0"), "{err}");
        let err = market
            .assembly_consumption(&catalog, SPACE, "app-1", &ids, "alice", 8_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_UNVERIFIED), "{err}");

        // 预览（require_verified = false）：行为不变——只产清单、不落使用记录
        assert!(assembly_plan(SPACE, &["comp-f1"])
            .build_deployment_in_market(&catalog, &market, false, 8_000)
            .is_ok());
        assert!(market.usages.is_empty(), "预览不得落使用记录");

        // 晋升为受控：正式产线放行（资产记录仍非 shared_verified），使用记录摘要 = 版本摘要、无授权
        market
            .promote_version(&fx.builds, &fx.designs, &fx.reqs, "comp-f1", "1.0.0", "alice", 6_500)
            .unwrap();
        assert!(!catalog.assets["comp-f1"].shared_verified, "F-1 不得改 shared_verified 的写入点");
        let manifest = assembly_plan(SPACE, &["comp-f1"])
            .build_deployment_in_market(&catalog, &market, true, 9_000)
            .unwrap();
        assert_eq!(manifest.resolved_assets.len(), 1);
        let usages = market
            .assembly_consumption(&catalog, SPACE, "app-1", &ids, "alice", 9_000)
            .unwrap();
        assert_eq!(usages.len(), 1);
        assert_eq!(usages[0].component_id, "comp-f1");
        assert_eq!(usages[0].version, "1.0.0");
        assert_eq!(usages[0].artifact_digest, D);
        assert_eq!(usages[0].grant_id, None);
        assert!(market.usages.is_empty(), "assembly_consumption 是纯校验，不得写");

        // 已撤回版本：阻止新组装
        market.revoke_version("comp-f1", "1.0.0", "缺陷", "alice", 9_500).unwrap();
        let err = assembly_plan(SPACE, &["comp-f1"])
            .build_deployment_in_market(&catalog, &market, true, 9_600)
            .unwrap_err();
        assert!(err.to_string().starts_with(AUDIT_LABEL_MARKET_REVOKED), "{err}");
        assert!(market
            .assembly_consumption(&catalog, SPACE, "app-2", &ids, "alice", 9_600)
            .is_err());

        // 遗留资产未晋升：仍被既有文案拒（resolve_component 遗留分支，AssemblyError::Invalid）
        let mut catalog2 = AssetCatalog::default();
        catalog2.register(legacy_asset("legacy-f1", "1.0.0")).unwrap();
        market
            .supplement_legacy(&fx.builds, &catalog2, legacy_supplement("legacy-f1", D, "bld-1"))
            .unwrap();
        let err = assembly_plan(SPACE, &["legacy-f1"])
            .build_deployment_in_market(&catalog2, &market, true, 9_000)
            .unwrap_err();
        assert!(matches!(err, crate::lines::AssemblyError::Invalid(_)), "{err:?}");
        assert!(
            err.to_string()
                .contains("构件资产 legacy-f1 尚未通过总厂「组件集成及共享」验证，禁止用于正式组装发布"),
            "{err}"
        );
        let err = market
            .assembly_consumption(&catalog2, SPACE, "app-3", &["legacy-f1".to_string()], "alice", 9_000)
            .unwrap_err();
        assert!(err.contains("尚未通过总厂「组件集成及共享」验证"), "{err}");
        // 预览口径不变：遗留资产未晋升时预览仍放行（补录已在）
        assert!(assembly_plan(SPACE, &["legacy-f1"])
            .build_deployment_in_market(&catalog2, &market, false, 9_000)
            .is_ok());
    }
}
