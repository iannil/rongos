//! 09.2 制品来源绑定、签名策略与验签、签发者撤销与离线规则库过期（分册 09 产品接入第二步）。
//!
//! - 制品来源绑定（6.15 P0）：制品摘要、源提交、依赖列表、构建环境、工具身份、签发者
//!   与撤销状态七项绑定；入库即要求齐全，准出核查逐项列缺项，任一缺失阻断。
//! - 签名策略与验签（签名策略单独评审）：策略记录为**受控数据**（策略 ID/版本、算法、
//!   信任根集合、必需签名者、状态）——草稿策略不生效；验签走成熟验签库 `ring`
//!   （Ed25519），未经验证的签名保持拒绝：验签失败 / 未知算法 / 信任根未受控 /
//!   策略未受控 / 签发者已撤销 一律显式拒绝。信任根内容只在数据面，代码里不硬编码。
//! - 签发者撤销：撤销记录追加保留（历史版本不覆盖）；撤销后其历史签名/证据不再有效，
//!   恢复（重新审签）保留全部历史。
//! - 离线规则库过期：查询面显示过期标志；已过期规则库使要求新鲜证据的准出请求被拒
//!   （`expired`）。
//! - 2.08 工具替换一致性：工具身份是数据（先登记后引用），同一检查在任意已登记工具
//!   身份下输出同构结果——本模块不对任何 vendor 特判。
//! - 4.03 变更可验审计 + 例外期限：同一制品（artifact_id）的提交/依赖/环境/工具/签发者
//!   任一变化都落变更记录（可按制品或来源摘要复核）；例外审批带期限，过期不豁免。
//!
//! 边界（计划册）：不做真实 CA/密钥托管/证书轮换；信任根与策略内容由主管方确认
//! （测试用固定测试密钥作不透明标识）；不做 09.3（审批/晋升重核、分级、跨域授权）。

use crate::ids::{is_safe_id, is_safe_version};
use crate::ontology::SbomDocument;
use ring::signature::{self, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// 09.2 归档标签：正常归档（制品绑定/工具身份/规则库等入档）——逐字写在
/// `GovernanceAudit.reason` 开头。
pub const AUDIT_LABEL_PROVENANCE_EVIDENCE: &str = "evidence";
/// 09.2 归档标签：过期拒绝（离线规则库过期 / 例外过期）。
pub const AUDIT_LABEL_PROVENANCE_EXPIRED: &str = "expired";
/// 09.2 归档标签：恢复（签发者撤销后经重新审签恢复；历史版本保留）。
pub const AUDIT_LABEL_PROVENANCE_REVIEWED: &str = "reviewed";
/// 09.2 归档标签：签发者撤销。
pub const AUDIT_LABEL_SIGNER_REVOKED: &str = "signer-revoked";
/// 09.2 归档标签：验签通过并入档。
pub const AUDIT_LABEL_SIGNATURE_VERIFIED: &str = "signature-verified";
/// 09.2 归档标签：验签被拒（未经验证的签名保持拒绝）。
pub const AUDIT_LABEL_SIGNATURE_REJECTED: &str = "signature-rejected";
/// 09.2 归档标签：签名策略受控（主管方确认）。
pub const AUDIT_LABEL_SIGPOLICY_CONTROLLED: &str = "sigpolicy-controlled";

/// 绑定 ID / 制品 ID / 策略 ID / 信任根 ID / 规则库 ID 的字节上限
pub const MAX_PROVENANCE_ID_BYTES: usize = 48;
/// 版本（策略/工具/依赖/规则库）的字节上限
pub const MAX_PROVENANCE_VERSION_BYTES: usize = 32;
/// 摘要串（制品摘要/依赖摘要）的字节上限——防呆护栏（同 09.1 口径）
pub const MAX_PROVENANCE_DIGEST_BYTES: usize = 8 * 1024;
/// 短文本（工具 vendor/工具 ID、构建环境三段、依赖名）的字节上限
pub const MAX_PROVENANCE_TEXT_BYTES: usize = 128;
/// 源提交 / 变更明细等回链文本的字节上限
pub const MAX_PROVENANCE_REF_BYTES: usize = 256;
/// 签发者身份的字节上限
pub const MAX_SIGNER_BYTES: usize = 64;
/// 单个绑定的依赖数上限
pub const MAX_DEPENDENCIES_PER_BINDING: usize = 512;
/// 单个策略的信任根数上限
pub const MAX_TRUST_ROOTS_PER_POLICY: usize = 32;
/// 单个策略的必需签名者数上限
pub const MAX_REQUIRED_SIGNERS: usize = 32;
/// 信任根公钥材料（数据面；hex）的字节上限
pub const MAX_PUBLIC_KEY_BYTES: usize = 256;
/// 签名串（hex）的字节上限
pub const MAX_SIGNATURE_BYTES: usize = 512;
/// 撤销原因 / 例外原因的字节上限（同 09.1 依据文本量级）
pub const MAX_REASON_BYTES: usize = 2048;

/// 准出缺项标识（逐项列出；任一缺失阻断）。
pub const GAP_ARTIFACT_DIGEST: &str = "binding:artifact_digest";
pub const GAP_SOURCE_COMMIT: &str = "binding:source_commit";
pub const GAP_DEPENDENCIES: &str = "binding:dependencies";
pub const GAP_BUILD_ENV: &str = "binding:build_env";
pub const GAP_TOOL_IDENTITY: &str = "binding:tool_identity";
pub const GAP_SIGNER: &str = "binding:signer";
pub const GAP_REVOCATION_STATUS: &str = "binding:revocation_status";
pub const GAP_SIGNATURE_VERIFICATION: &str = "signature_verification";
/// 准出缺项：有效验签的签发者与绑定声明的签发者不符（**不可豁免**——签发者绑定须有
/// 证据支撑）。
pub const GAP_SIGNER_MISMATCH: &str = "binding:signer_mismatch";

/// 可被例外审批豁免的缺项（带期限，过期不豁免）。
/// 撤销状态与签名验证**不可豁免**：撤销优先、未经验证的签名保持拒绝。
pub const WAIVABLE_REQUIREMENTS: [&str; 6] = [
    GAP_ARTIFACT_DIGEST,
    GAP_SOURCE_COMMIT,
    GAP_DEPENDENCIES,
    GAP_BUILD_ENV,
    GAP_TOOL_IDENTITY,
    GAP_SIGNER,
];

/// 签名算法（固定枚举；实现支持 Ed25519）。未知算法在验签入口显式拒绝。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    Ed25519,
}

impl SignatureAlgorithm {
    pub fn as_label(self) -> &'static str {
        match self {
            SignatureAlgorithm::Ed25519 => "ed25519",
        }
    }

    /// 算法标签解析：未知算法一律拒绝（未经验证的签名保持拒绝）。
    pub fn parse(label: &str) -> Result<Self, String> {
        match label {
            "ed25519" => Ok(SignatureAlgorithm::Ed25519),
            other => Err(format!(
                "未知签名算法 {other:?}（实现支持: ed25519）——未知算法一律拒绝验签"
            )),
        }
    }
}

/// 签名策略状态：草稿（不生效）或受控（主管方确认后生效）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyStatus {
    #[default]
    Draft,
    Controlled {
        by: String,
        at_ms: u64,
    },
}

/// 信任根（主管方确认的公钥材料；数据面——代码里不硬编码任何信任根）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    /// 信任根标识（示例用短串 opaque 测试标识）
    pub root_id: String,
    /// 公钥材料（Ed25519 公钥 hex；真实密钥由主管方在数据面确认）
    pub public_key: String,
}

impl TrustRoot {
    pub fn validate(&self, who: &str) -> Result<(), String> {
        if !is_safe_id(&self.root_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("{who} 的信任根 ID 非法: {:?}", self.root_id));
        }
        if self.public_key.trim().is_empty() || self.public_key.len() > MAX_PUBLIC_KEY_BYTES {
            return Err(format!(
                "{who} 的信任根 {} 公钥材料为空或超过 {MAX_PUBLIC_KEY_BYTES} 字节",
                self.root_id
            ));
        }
        Ok(())
    }
}

/// 签名策略记录（一个（策略 ID × 版本）一代；受控才生效）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignaturePolicyRecord {
    pub policy_id: String,
    pub version: String,
    /// 算法（固定枚举）
    pub algorithm: SignatureAlgorithm,
    /// 信任根集合（主管方确认；登记时随策略携带，生效须策略受控）
    pub trust_roots: Vec<TrustRoot>,
    /// 必需签名者/角色（可签发者集合）
    pub required_signers: Vec<String>,
    pub status: PolicyStatus,
    pub registered_by: String,
    pub at_ms: u64,
}

impl SignaturePolicyRecord {
    /// 结构自洽校验（登记与 WAL 重放共用）：登记态必须是草稿（受控走显式批准动作）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("签名策略 {}@{}", self.policy_id, self.version);
        if !is_safe_id(&self.policy_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("{who} 的策略 ID 非法: {:?}", self.policy_id));
        }
        if !is_safe_version(&self.version, MAX_PROVENANCE_VERSION_BYTES) {
            return Err(format!("{who} 的版本非法: {:?}", self.version));
        }
        if self.trust_roots.is_empty() || self.trust_roots.len() > MAX_TRUST_ROOTS_PER_POLICY {
            return Err(format!(
                "{who} 的信任根集合须非空且不超过 {MAX_TRUST_ROOTS_PER_POLICY} 个（当前 {}）",
                self.trust_roots.len()
            ));
        }
        for root in &self.trust_roots {
            root.validate(&who)?;
        }
        let mut root_ids: Vec<&str> = self.trust_roots.iter().map(|r| r.root_id.as_str()).collect();
        root_ids.sort_unstable();
        if root_ids.windows(2).any(|w| w[0] == w[1]) {
            return Err(format!("{who} 的信任根 ID 重复"));
        }
        if self.required_signers.is_empty() || self.required_signers.len() > MAX_REQUIRED_SIGNERS {
            return Err(format!(
                "{who} 的必需签名者须非空且不超过 {MAX_REQUIRED_SIGNERS} 个（当前 {}）",
                self.required_signers.len()
            ));
        }
        for signer in &self.required_signers {
            if signer.trim().is_empty() || signer.len() > MAX_SIGNER_BYTES {
                return Err(format!("{who} 的必需签名者非法: {signer:?}"));
            }
        }
        let mut signers: Vec<&str> = self.required_signers.iter().map(String::as_str).collect();
        signers.sort_unstable();
        if signers.windows(2).any(|w| w[0] == w[1]) {
            return Err(format!("{who} 的必需签名者重复"));
        }
        if self.registered_by.trim().is_empty() {
            return Err(format!("{who} 缺登记人"));
        }
        if !matches!(self.status, PolicyStatus::Draft) {
            return Err(format!("{who} 登记时状态必须是草稿（受控走显式批准动作）"));
        }
        Ok(())
    }

    /// 是否受控（受控策略才生效）。
    pub fn controlled(&self) -> bool {
        matches!(self.status, PolicyStatus::Controlled { .. })
    }
}

/// 工具身份（2.08：工具身份是数据——替换供应商工具不改任何判定路径）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ToolIdentity {
    pub vendor: String,
    pub tool_id: String,
    pub version: String,
}

impl ToolIdentity {
    /// 复合键：`vendor/tool_id@version`。
    pub fn key(&self) -> String {
        format!("{}/{}@{}", self.vendor, self.tool_id, self.version)
    }

    pub fn label(&self) -> String {
        format!("工具身份 {}/{}@{}", self.vendor, self.tool_id, self.version)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.vendor.trim().is_empty() || self.vendor.len() > MAX_PROVENANCE_TEXT_BYTES {
            return Err(format!("工具身份的 vendor 为空或超过 {MAX_PROVENANCE_TEXT_BYTES} 字节"));
        }
        if self.tool_id.trim().is_empty() || self.tool_id.len() > MAX_PROVENANCE_TEXT_BYTES {
            return Err(format!("工具身份的 tool_id 为空或超过 {MAX_PROVENANCE_TEXT_BYTES} 字节"));
        }
        if !is_safe_version(&self.version, MAX_PROVENANCE_VERSION_BYTES) {
            return Err(format!("工具身份的版本非法: {:?}", self.version));
        }
        Ok(())
    }
}

/// 依赖项（依赖名 + 版本 + 摘要）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProvenanceDependency {
    pub name: String,
    pub version: String,
    pub digest: String,
}

impl ProvenanceDependency {
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() || self.name.len() > MAX_PROVENANCE_TEXT_BYTES {
            return Err(format!("依赖名非法: {:?}", self.name));
        }
        if !is_safe_version(&self.version, MAX_PROVENANCE_VERSION_BYTES) {
            return Err(format!("依赖 {} 的版本非法: {:?}", self.name, self.version));
        }
        if self.digest.is_empty() || self.digest.len() > MAX_PROVENANCE_DIGEST_BYTES {
            return Err(format!("依赖 {} 缺摘要或摘要超长", self.name));
        }
        Ok(())
    }
}

/// 构建环境（工具链 / 目标平台 / 环境标识）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BuildEnvironment {
    pub toolchain: String,
    pub target: String,
    pub env_id: String,
}

impl BuildEnvironment {
    pub fn validate(&self) -> Result<(), String> {
        for (label, value) in [
            ("工具链", &self.toolchain),
            ("目标平台", &self.target),
            ("环境标识", &self.env_id),
        ] {
            if value.trim().is_empty() || value.len() > MAX_PROVENANCE_TEXT_BYTES {
                return Err(format!("构建环境的{label}为空或超过 {MAX_PROVENANCE_TEXT_BYTES} 字节"));
            }
        }
        Ok(())
    }
}

/// 制品来源绑定记录：制品摘要、源提交、依赖列表、构建环境、工具身份、签发者
/// （撤销状态由签发者撤销台账推导，不随绑定落字段）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceBinding {
    pub binding_id: String,
    pub organization: String,
    pub space_id: String,
    /// 制品标识（跨构建稳定；变更检测键）
    pub artifact_id: String,
    /// 制品摘要（准出对象摘要）
    pub artifact_digest: String,
    /// 源提交
    pub source_commit: String,
    /// 依赖列表（按（名, 版本）升序且不重复——确定性输入）
    pub dependencies: Vec<ProvenanceDependency>,
    pub build_env: BuildEnvironment,
    pub tool: ToolIdentity,
    /// 签发者身份
    pub signer: String,
    pub registered_by: String,
    pub at_ms: u64,
}

impl ProvenanceBinding {
    /// 结构自洽校验（登记与 WAL 重放共用）：七项绑定齐全（撤销状态另行推导）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("来源绑定 {}", self.binding_id);
        if !is_safe_id(&self.binding_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("{who} 的绑定 ID 非法: {:?}", self.binding_id));
        }
        if !is_safe_id(&self.organization, MAX_PROVENANCE_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROVENANCE_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        if !is_safe_id(&self.artifact_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("{who} 的制品 ID 非法: {:?}", self.artifact_id));
        }
        if self.artifact_digest.is_empty() || self.artifact_digest.len() > MAX_PROVENANCE_DIGEST_BYTES {
            return Err(format!("{who} 缺制品摘要或摘要超长"));
        }
        if self.source_commit.trim().is_empty() || self.source_commit.len() > MAX_PROVENANCE_REF_BYTES {
            return Err(format!("{who} 缺源提交或超过 {MAX_PROVENANCE_REF_BYTES} 字节"));
        }
        if self.dependencies.is_empty() || self.dependencies.len() > MAX_DEPENDENCIES_PER_BINDING {
            return Err(format!(
                "{who} 的依赖列表须非空且不超过 {MAX_DEPENDENCIES_PER_BINDING} 项（当前 {}）",
                self.dependencies.len()
            ));
        }
        for dep in &self.dependencies {
            dep.validate()?;
        }
        if self
            .dependencies
            .windows(2)
            .any(|w| (w[0].name.as_str(), w[0].version.as_str()) >= (w[1].name.as_str(), w[1].version.as_str()))
        {
            return Err(format!("{who} 的依赖列表须按（名, 版本）升序且不重复"));
        }
        self.build_env.validate()?;
        self.tool.validate()?;
        if self.signer.trim().is_empty() || self.signer.len() > MAX_SIGNER_BYTES {
            return Err(format!("{who} 缺签发者或签发者超长"));
        }
        if self.registered_by.trim().is_empty() {
            return Err(format!("{who} 缺登记人"));
        }
        Ok(())
    }
}

/// 变更面（4.03）：同一制品的提交/依赖/环境/工具/签发者任一变化。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceField {
    SourceCommit,
    Dependencies,
    BuildEnv,
    Tool,
    Signer,
}

impl ProvenanceField {
    pub fn as_label(self) -> &'static str {
        match self {
            ProvenanceField::SourceCommit => "source_commit",
            ProvenanceField::Dependencies => "dependencies",
            ProvenanceField::BuildEnv => "build_env",
            ProvenanceField::Tool => "tool",
            ProvenanceField::Signer => "signer",
        }
    }

    pub const ALL: [ProvenanceField; 5] = [
        ProvenanceField::SourceCommit,
        ProvenanceField::Dependencies,
        ProvenanceField::BuildEnv,
        ProvenanceField::Tool,
        ProvenanceField::Signer,
    ];
}

/// 变更记录（可按制品或来源摘要复核；追加保留）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceChangeRecord {
    /// 变更 ID（确定性：`绑定 ID#字段`）
    pub change_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_id: String,
    /// 变更后的制品摘要
    pub artifact_digest: String,
    /// 变更前的制品摘要（首次绑定为空串）
    pub previous_digest: String,
    pub field: ProvenanceField,
    pub detail: String,
    pub by: String,
    pub at_ms: u64,
}

/// 验签提交（数据面输入）：算法、信任根、签发者、签名。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignatureSubmission {
    /// 算法标签（字符串——未知算法在验签入口显式拒绝）
    pub algorithm: String,
    /// 信任根标识（须在受控策略的信任根集合内）
    pub trust_root: String,
    /// 签发者（须在策略的必需签名者内且未撤销）
    pub signer: String,
    /// 签名（hex；覆盖制品摘要串）
    pub signature: String,
}

impl SignatureSubmission {
    pub fn validate(&self) -> Result<(), String> {
        if self.trust_root.trim().is_empty() || self.trust_root.len() > MAX_PROVENANCE_ID_BYTES {
            return Err(format!("验签提交的信任根非法: {:?}", self.trust_root));
        }
        if self.signer.trim().is_empty() || self.signer.len() > MAX_SIGNER_BYTES {
            return Err(format!("验签提交的签发者非法: {:?}", self.signer));
        }
        if self.signature.trim().is_empty() || self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(format!("验签提交的签名串为空或超过 {MAX_SIGNATURE_BYTES} 字节"));
        }
        Ok(())
    }
}

/// 验签记录（通过才入档；历史保留——撤销后重新审签不覆盖旧记录）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignatureVerification {
    pub verification_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// `策略 ID@版本`
    pub policy: String,
    pub algorithm: SignatureAlgorithm,
    pub trust_root: String,
    pub signer: String,
    /// 签名字节的 SHA-256（召回判据）：撤销使该验签记录失效时，这枚签名被**永久召回**——
    /// 恢复签发者不得让同一份签名字节复活。旧快照无此字段时为空串（空串永不匹配真实摘要）。
    #[serde(default)]
    pub signature_digest: String,
    pub verified_by: String,
    pub at_ms: u64,
}

/// 签发者撤销/恢复动作。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignerRevocationAction {
    Revoke,
    Reinstate,
}

impl SignerRevocationAction {
    pub fn as_label(self) -> &'static str {
        match self {
            SignerRevocationAction::Revoke => "revoke",
            SignerRevocationAction::Reinstate => "reinstate",
        }
    }
}

/// 签发者撤销台账的一条记录（追加保留；最近一条决定当前状态）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SignerRevocationRecord {
    pub organization: String,
    pub signer: String,
    pub action: SignerRevocationAction,
    /// 撤销原因或恢复依据
    pub reason: String,
    pub by: String,
    pub at_ms: u64,
}

impl SignerRevocationRecord {
    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.organization, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("签发者撤销的组织 ID 非法: {:?}", self.organization));
        }
        if self.signer.trim().is_empty() || self.signer.len() > MAX_SIGNER_BYTES {
            return Err(format!("签发者撤销的签发者非法: {:?}", self.signer));
        }
        if self.reason.trim().is_empty() || self.reason.len() > MAX_REASON_BYTES {
            return Err(format!("签发者撤销的原因/依据为空或超过 {MAX_REASON_BYTES} 字节"));
        }
        if self.by.trim().is_empty() {
            return Err("签发者撤销的操作人不能为空".into());
        }
        Ok(())
    }
}

/// 离线规则库（带有效期）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RulePack {
    pub pack_id: String,
    pub version: String,
    /// 有效期截止（`valid_until_ms > now` 才未过期，严格大于）
    pub valid_until_ms: u64,
    pub registered_by: String,
    pub at_ms: u64,
}

impl RulePack {
    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.pack_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("规则库 ID 非法: {:?}", self.pack_id));
        }
        if !is_safe_version(&self.version, MAX_PROVENANCE_VERSION_BYTES) {
            return Err(format!("规则库 {} 的版本非法: {:?}", self.pack_id, self.version));
        }
        if self.registered_by.trim().is_empty() {
            return Err(format!("规则库 {} 缺登记人", self.pack_id));
        }
        Ok(())
    }
}

/// 规则库查询面状态（过期标志可见）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RulePackStatus {
    pub pack_id: String,
    pub version: String,
    pub valid_until_ms: u64,
    pub at_ms: u64,
    /// 已过期（`valid_until_ms <= now`）
    pub expired: bool,
}

/// 例外审批（带期限；过期不豁免；只可豁免来源绑定类缺项）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceException {
    pub exception_id: String,
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// 豁免的缺项标识（须在 `WAIVABLE_REQUIREMENTS` 内）
    pub requirement: String,
    pub reason: String,
    pub approved_by: String,
    /// 例外期限（`valid_until_ms > now` 才豁免，严格大于）
    pub valid_until_ms: u64,
    pub at_ms: u64,
}

impl ProvenanceException {
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("例外 {}", self.exception_id);
        if !is_safe_id(&self.exception_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("{who} 的例外 ID 非法: {:?}", self.exception_id));
        }
        if !is_safe_id(&self.organization, MAX_PROVENANCE_ID_BYTES)
            || !is_safe_id(&self.space_id, MAX_PROVENANCE_ID_BYTES)
        {
            return Err(format!("{who} 的组织/空间 ID 非法"));
        }
        if self.artifact_digest.is_empty() || self.artifact_digest.len() > MAX_PROVENANCE_DIGEST_BYTES {
            return Err(format!("{who} 缺制品摘要或摘要超长"));
        }
        if !WAIVABLE_REQUIREMENTS.contains(&self.requirement.as_str()) {
            return Err(format!(
                "{who} 的缺项 {} 不可豁免（仅来源绑定类缺项可例外审批；撤销状态与签名验证不可豁免）",
                self.requirement
            ));
        }
        if self.reason.trim().is_empty() || self.reason.len() > MAX_REASON_BYTES {
            return Err(format!("{who} 的原因为空或超过 {MAX_REASON_BYTES} 字节"));
        }
        if self.approved_by.trim().is_empty() {
            return Err(format!("{who} 缺批准人"));
        }
        Ok(())
    }
}

/// 缺项被未过期例外豁免的凭据。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExceptionWaiver {
    pub exception_id: String,
    pub approved_by: String,
    pub valid_until_ms: u64,
}

/// 准出缺项（逐项列出；`waived_by` 为 Some 时该缺项被未过期例外豁免）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceGap {
    pub requirement: String,
    pub detail: String,
    pub waived_by: Option<ExceptionWaiver>,
}

/// 制品来源准出核查报告。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceReadinessReport {
    pub organization: String,
    pub space_id: String,
    pub artifact_digest: String,
    /// 参与核查的来源绑定（该空间该摘要的最新一条；无则 None）
    pub binding: Option<ProvenanceBinding>,
    /// 缺项（逐项；被未过期例外豁免者带 `waived_by`）
    pub gaps: Vec<ProvenanceGap>,
    pub signature_verified: bool,
    pub signer_revoked: bool,
    /// 参与核查的规则库及其过期状态（查询面可见）
    pub rule_packs: Vec<RulePackStatus>,
    /// 该制品的变更轨迹（按制品 ID；可按来源摘要复核）
    pub changes: Vec<ProvenanceChangeRecord>,
    pub passed: bool,
}

/// SBOM 衔接：同一制品在 SBOM 面关联到源提交、构建环境、依赖与签名。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SbomProvenanceLink {
    pub space_id: String,
    pub artifact_id: String,
    pub artifact_digest: String,
    pub source_commit: String,
    pub build_env: BuildEnvironment,
    /// 依赖名（升序；均已在 SBOM 清单内）
    pub dependencies: Vec<String>,
    pub tool: ToolIdentity,
    pub signer: String,
    pub signature_verified: bool,
    pub signer_revoked: bool,
}

/// 09.2 存储：制品来源绑定、工具身份、签名策略、验签记录、签发者撤销台账、
/// 离线规则库、例外审批与变更记录。所有写方法登记与 WAL 重放共用同一校验。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvenanceStore {
    /// 制品来源绑定（按绑定 ID 保存）
    pub bindings: BTreeMap<String, ProvenanceBinding>,
    /// 同摘要换源重建时，旧验签只留档，不自动授权新来源。
    #[serde(default)]
    pub rebind_floors: BTreeMap<String, usize>,
    /// 已登记的工具身份（按 `vendor/tool_id@version` 键保存）
    pub tools: BTreeMap<String, ToolIdentity>,
    /// 签名策略（按 `策略 ID@版本` 键保存）
    pub policies: BTreeMap<String, SignaturePolicyRecord>,
    /// 验签记录（按验签序追加；历史保留）
    pub verifications: Vec<SignatureVerification>,
    /// 签发者撤销台账（按操作序追加；历史保留）
    pub signer_revocations: Vec<SignerRevocationRecord>,
    /// 离线规则库（按 `规则库 ID@版本` 键保存）
    pub rule_packs: BTreeMap<String, RulePack>,
    /// 例外审批（按例外 ID 保存）
    pub exceptions: BTreeMap<String, ProvenanceException>,
    /// 变更记录（按登记序追加）
    pub changes: Vec<ProvenanceChangeRecord>,
}

/// 严格 hex 解码（大小写均可；奇数长度或非 hex 字节即非法）。
fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if text.len() % 2 != 0 {
        return Err("hex 串长度为奇数".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let nibble = |b: u8| -> Result<u8, String> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("含非 hex 字节".into()),
        }
    };
    for pair in bytes.chunks(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Ok(out)
}

/// hex 编码（小写）。
pub fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Ed25519 验签（成熟验签库 `ring`；不自研密码学）。
pub fn verify_ed25519(public_key: &str, message: &[u8], signature_hex: &str) -> Result<(), String> {
    let key = decode_hex(public_key).map_err(|e| format!("信任根公钥非法（{e}）"))?;
    let sig = decode_hex(signature_hex).map_err(|e| format!("签名串非法（{e}）"))?;
    UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(message, &sig)
        .map_err(|_| "Ed25519 签名校验未通过".to_string())
}

/// 签名字节的 SHA-256（召回判据）：对解码后的签名字节取摘要（hex 大小写归一）。
fn signature_digest_of(signature_hex: &str) -> Result<String, String> {
    let bytes = decode_hex(signature_hex).map_err(|e| format!("签名串非法（{e}）"))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(encode_hex(&hasher.finalize()))
}

impl ProvenanceStore {
    /// 复合键：`ID@版本`（两字段字符集不含 `@`，编码无歧义）。
    pub fn key(id: &str, version: &str) -> String {
        format!("{id}@{version}")
    }

    /// 工具身份登记（2.08：工具身份是数据）：键已存在拒绝。
    pub fn register_tool(&mut self, tool: ToolIdentity) -> Result<(), String> {
        tool.validate()?;
        let key = tool.key();
        if self.tools.contains_key(&key) {
            return Err(format!("工具身份已登记，拒绝重复登记: {key}"));
        }
        self.tools.insert(key, tool);
        Ok(())
    }

    /// 签名策略登记（草稿态）：键已存在拒绝；登记态必须是草稿。
    pub fn register_policy(&mut self, record: SignaturePolicyRecord) -> Result<(), String> {
        record.validate()?;
        let key = Self::key(&record.policy_id, &record.version);
        if self.policies.contains_key(&key) {
            return Err(format!("签名策略已存在，拒绝重复登记: {key}"));
        }
        self.policies.insert(key, record);
        Ok(())
    }

    /// 签名策略受控（主管方确认生效）：草稿 → 受控；已受控拒绝重复批准。
    pub fn control_policy(
        &mut self,
        policy_id: &str,
        version: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<SignaturePolicyRecord, String> {
        if by.trim().is_empty() {
            return Err(format!("签名策略 {policy_id}@{version} 的批准人不能为空"));
        }
        let key = Self::key(policy_id, version);
        let record = self
            .policies
            .get_mut(&key)
            .ok_or_else(|| format!("签名策略不存在: {key}"))?;
        if let PolicyStatus::Controlled { by: prev, .. } = &record.status {
            return Err(format!("签名策略 {key} 已受控（批准人 {prev}），拒绝重复批准"));
        }
        record.status = PolicyStatus::Controlled { by: by.to_string(), at_ms };
        Ok(record.clone())
    }

    /// 制品来源绑定登记：七项齐全、工具身份须已登记、同一（组织/空间/摘要）只绑一次；
    /// 与同制品上一条绑定相比，提交/依赖/环境/工具/签发者任一变化落变更记录。
    pub fn register_binding(
        &mut self,
        binding: ProvenanceBinding,
    ) -> Result<Vec<ProvenanceChangeRecord>, String> {
        self.register_binding_inner(binding,None)
    }

    pub fn register_build_binding(&mut self,binding:ProvenanceBinding,builds:&crate::build::BuildStore,
        designs:&crate::design::DesignStore)->Result<Vec<ProvenanceChangeRecord>,String> {
        self.register_binding_inner(binding,Some((builds,designs)))
    }

    fn register_binding_inner(&mut self,binding:ProvenanceBinding,
        context:Option<(&crate::build::BuildStore,&crate::design::DesignStore)>)->Result<Vec<ProvenanceChangeRecord>,String> {
        binding.validate()?;
        if self.bindings.contains_key(&binding.binding_id) {
            return Err(format!("来源绑定已存在，拒绝重复登记: {}", binding.binding_id));
        }
        let tool_key = binding.tool.key();
        if !self.tools.contains_key(&tool_key) {
            return Err(format!(
                "来源绑定 {} 引用的工具身份未登记: {tool_key}（工具身份是数据，须先登记后引用）",
                binding.binding_id
            ));
        }
        if let Some(existing) = self.bindings.values().filter(|b| {
            b.organization == binding.organization && b.space_id == binding.space_id
                && b.artifact_digest == binding.artifact_digest
        }).max_by_key(|b| (b.at_ms,b.binding_id.as_str())) {
            // 只为同一制品、同一签发者、现行通过的换源重建开放补证。普通重复登记仍拒绝。
            let rebuilt = context.is_some_and(|(builds,designs)| {
                builds.builds.values().filter(|b| b.organization == binding.organization
                    && b.space_id == binding.space_id && b.artifact_digest == binding.artifact_digest
                    && builds.build_is_current(designs,b).is_ok())
                    .max_by_key(|b| (b.at_ms,b.build_id.as_str())).is_some_and(|b| {
                        b.commit_id == binding.source_commit && b.at_ms <= binding.at_ms
                        // rebuilt_from 是同变更最近的失效构建，可能是另一制品。
                        // 只接受同项目、同变更、同摘要且与旧绑定提交吻合的真实失效前身。
                        && b.rebuilt_from.is_some() && builds.builds.values().any(|old| {
                            old.organization == b.organization && old.space_id == b.space_id
                            && old.project_id == b.project_id && old.change_id == b.change_id
                            && old.change_version < b.change_version
                            && old.artifact_digest == b.artifact_digest && old.commit_id == existing.source_commit
                            && old.status == crate::build::BuildStatus::Invalidated
                        })
                    })
            });
            if !rebuilt || binding.artifact_id != existing.artifact_id || binding.signer != existing.signer
                || binding.source_commit == existing.source_commit || binding.at_ms <= existing.at_ms {
                return Err(format!("制品摘要 {} 在空间 {} 已有来源绑定 {}，拒绝重复绑定",
                    binding.artifact_digest, binding.space_id, existing.binding_id));
            }
            self.rebind_floors.insert(binding.binding_id.clone(), self.verifications.len());
        }
        // 变更检测（4.03）：与同制品上一条绑定逐面比对，由输入确定性推导（重放同源）
        let previous = self
            .bindings
            .values()
            .filter(|b| {
                b.organization == binding.organization
                    && b.space_id == binding.space_id
                    && b.artifact_id == binding.artifact_id
            })
            .max_by_key(|b| (b.at_ms, b.binding_id.as_str()))
            .cloned();
        let mut changes = Vec::new();
        if let Some(prev) = previous {
            for field in ProvenanceField::ALL {
                let detail = match field {
                    ProvenanceField::SourceCommit if prev.source_commit != binding.source_commit => {
                        Some(format!("源提交 {} -> {}", prev.source_commit, binding.source_commit))
                    }
                    ProvenanceField::Dependencies if prev.dependencies != binding.dependencies => Some(format!(
                        "依赖列表 {} 项 -> {} 项",
                        prev.dependencies.len(),
                        binding.dependencies.len()
                    )),
                    ProvenanceField::BuildEnv if prev.build_env != binding.build_env => Some(format!(
                        "构建环境 {}/{}/{} -> {}/{}/{}",
                        prev.build_env.toolchain,
                        prev.build_env.target,
                        prev.build_env.env_id,
                        binding.build_env.toolchain,
                        binding.build_env.target,
                        binding.build_env.env_id
                    )),
                    ProvenanceField::Tool if prev.tool != binding.tool => {
                        Some(format!("工具身份 {} -> {}", prev.tool.key(), binding.tool.key()))
                    }
                    ProvenanceField::Signer if prev.signer != binding.signer => {
                        Some(format!("签发者 {} -> {}", prev.signer, binding.signer))
                    }
                    _ => None,
                };
                if let Some(detail) = detail {
                    changes.push(ProvenanceChangeRecord {
                        change_id: format!("{}#{}", binding.binding_id, field.as_label()),
                        organization: binding.organization.clone(),
                        space_id: binding.space_id.clone(),
                        artifact_id: binding.artifact_id.clone(),
                        artifact_digest: binding.artifact_digest.clone(),
                        previous_digest: prev.artifact_digest.clone(),
                        field,
                        detail,
                        by: binding.registered_by.clone(),
                        at_ms: binding.at_ms,
                    });
                }
            }
        }
        self.bindings.insert(binding.binding_id.clone(), binding);
        self.changes.extend(changes.iter().cloned());
        Ok(changes)
    }

    /// 验签并入档：受控策略 + 受控信任根 + 已知算法 + 签发者在策略内且未撤销 +
    /// `ring` Ed25519 校验通过才入档；任一不满足显式拒绝（未经验证的签名保持拒绝）。
    #[allow(clippy::too_many_arguments)]
    pub fn verify_signature(
        &mut self,
        verification_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        policy_id: &str,
        policy_version: &str,
        submission: &SignatureSubmission,
        by: &str,
        at_ms: u64,
    ) -> Result<SignatureVerification, String> {
        if !is_safe_id(verification_id, MAX_PROVENANCE_ID_BYTES) {
            return Err(format!("验签 ID 非法: {verification_id:?}"));
        }
        if !is_safe_id(organization, MAX_PROVENANCE_ID_BYTES)
            || !is_safe_id(space_id, MAX_PROVENANCE_ID_BYTES)
        {
            return Err(format!("验签 {verification_id} 的组织/空间 ID 非法"));
        }
        if artifact_digest.is_empty() || artifact_digest.len() > MAX_PROVENANCE_DIGEST_BYTES {
            return Err(format!("验签 {verification_id} 缺制品摘要或摘要超长"));
        }
        if by.trim().is_empty() {
            return Err(format!("验签 {verification_id} 的验签人不能为空"));
        }
        submission.validate()?;
        // 召回判据：撤销时失效的验签记录上的签名被**永久召回**——恢复签发者不得让同一份
        // 签名字节复活，须提交新签名。
        let signature_digest = signature_digest_of(&submission.signature)?;
        if self.signature_recalled(artifact_digest, &signature_digest) {
            return Err(format!(
                "签名（摘要 {signature_digest}）在签发者撤销时已被召回：撤销后该签名永久失效，恢复签发者须提交新签名"
            ));
        }
        if self
            .verifications
            .iter()
            .any(|v| v.verification_id == verification_id)
        {
            return Err(format!("验签记录已存在，拒绝重复登记: {verification_id}"));
        }
        let policy_key = Self::key(policy_id, policy_version);
        let policy = self
            .policies
            .get(&policy_key)
            .cloned()
            .ok_or_else(|| format!("签名策略不存在: {policy_key}"))?;
        if !policy.controlled() {
            return Err(format!(
                "签名策略 {policy_key} 未受控（草稿不生效），拒绝验签——未经验证的签名保持拒绝"
            ));
        }
        let algorithm = SignatureAlgorithm::parse(&submission.algorithm)?;
        if algorithm != policy.algorithm {
            return Err(format!(
                "验签算法 {} 与受控策略 {policy_key} 的算法 {} 不一致，拒绝验签",
                algorithm.as_label(),
                policy.algorithm.as_label()
            ));
        }
        let Some(root) = policy.trust_roots.iter().find(|r| r.root_id == submission.trust_root) else {
            return Err(format!(
                "信任根 {} 不在受控策略 {policy_key} 的信任根集合内（信任根未受控），拒绝验签",
                submission.trust_root
            ));
        };
        if !policy.required_signers.iter().any(|s| s == &submission.signer) {
            return Err(format!(
                "签发者 {} 不在受控策略 {policy_key} 的必需签名者内，拒绝验签",
                submission.signer
            ));
        }
        if self.signer_revoked(organization, &submission.signer) {
            return Err(format!(
                "签发者 {} 在组织 {organization} 已撤销，其签名不再有效，拒绝验签",
                submission.signer
            ));
        }
        verify_ed25519(&root.public_key, artifact_digest.as_bytes(), &submission.signature)
            .map_err(|e| format!("制品 {artifact_digest} 验签失败: {e}"))?;
        let record = SignatureVerification {
            verification_id: verification_id.to_string(),
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            artifact_digest: artifact_digest.to_string(),
            policy: policy_key,
            algorithm,
            trust_root: submission.trust_root.clone(),
            signer: submission.signer.clone(),
            signature_digest,
            verified_by: by.to_string(),
            at_ms,
        };
        self.verifications.push(record.clone());
        Ok(record)
    }

    /// 签发者撤销/恢复：追加一条台账记录（历史保留）；同态重复操作拒绝。
    pub fn record_signer_revocation(&mut self, record: SignerRevocationRecord) -> Result<(), String> {
        record.validate()?;
        let revoked = self.signer_revoked(&record.organization, &record.signer);
        match (revoked, record.action) {
            (true, SignerRevocationAction::Revoke) => {
                return Err(format!(
                    "签发者 {} 在组织 {} 已处于撤销态，拒绝重复撤销",
                    record.signer, record.organization
                ));
            }
            (false, SignerRevocationAction::Reinstate) => {
                return Err(format!(
                    "签发者 {} 在组织 {} 未处于撤销态，拒绝恢复（恢复须先撤销）",
                    record.signer, record.organization
                ));
            }
            _ => {}
        }
        self.signer_revocations.push(record);
        Ok(())
    }

    /// 签发者当前是否处于撤销态（该组织该签发者最近一条台账记录决定；历史保留）。
    pub fn signer_revoked(&self, organization: &str, signer: &str) -> bool {
        self.signer_revocations
            .iter()
            .rev()
            .find(|r| r.organization == organization && r.signer == signer)
            .is_some_and(|r| r.action == SignerRevocationAction::Revoke)
    }

    /// 离线规则库登记（带有效期）：键已存在拒绝；登记时已过期拒绝（`expired`）。
    pub fn set_rule_pack(&mut self, pack: RulePack) -> Result<(), String> {
        pack.validate()?;
        if pack.valid_until_ms <= pack.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_PROVENANCE_EXPIRED}: 规则库 {}@{} 登记时已过期（有效期至 {} ≤ 登记 {}），拒绝登记——过期规则库不得冒充在档",
                pack.pack_id, pack.version, pack.valid_until_ms, pack.at_ms
            ));
        }
        let key = Self::key(&pack.pack_id, &pack.version);
        if self.rule_packs.contains_key(&key) {
            return Err(format!("规则库已存在，拒绝重复登记: {key}"));
        }
        self.rule_packs.insert(key, pack);
        Ok(())
    }

    /// 规则库查询面（过期标志可见）。
    pub fn rule_pack_listing(&self, now: u64) -> Vec<RulePackStatus> {
        self.rule_packs
            .values()
            .map(|pack| RulePackStatus {
                pack_id: pack.pack_id.clone(),
                version: pack.version.clone(),
                valid_until_ms: pack.valid_until_ms,
                at_ms: pack.at_ms,
                expired: pack.valid_until_ms <= now,
            })
            .collect()
    }

    /// 例外审批登记（带期限）：例外 ID 唯一；登记时已过期拒绝；只可豁免来源绑定类缺项。
    pub fn register_exception(&mut self, exception: ProvenanceException) -> Result<(), String> {
        exception.validate()?;
        if exception.valid_until_ms <= exception.at_ms {
            return Err(format!(
                "{AUDIT_LABEL_PROVENANCE_EXPIRED}: 例外 {} 登记时已过期（截止 {} ≤ 登记 {}），过期例外不豁免，拒绝登记",
                exception.exception_id, exception.valid_until_ms, exception.at_ms
            ));
        }
        if self.exceptions.contains_key(&exception.exception_id) {
            return Err(format!("例外已存在，拒绝重复登记: {}", exception.exception_id));
        }
        self.exceptions.insert(exception.exception_id.clone(), exception);
        Ok(())
    }

    fn verification_floor(&self,org:&str,space:&str,digest:&str)->usize {
        self.bindings.values().filter(|b|b.organization == org && b.space_id == space && b.artifact_digest == digest)
            .filter_map(|b|self.rebind_floors.get(&b.binding_id)).copied().max().unwrap_or_default()
    }

    /// 当前有效的验签记录：该（组织/空间/摘要）最近一条、策略仍受控、签发者未撤销
    /// 且其签发之后没有发生过撤销（撤销后其历史签名不再有效；恢复不复活旧记录，
    /// 须重新审签）。
    pub fn effective_verification(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
    ) -> Option<&SignatureVerification> {
        self.verifications.iter().skip(self.verification_floor(organization,space_id,artifact_digest)).rev().find(|v| {
            v.organization == organization
                && v.space_id == space_id
                && v.artifact_digest == artifact_digest
                && self.verification_intact(v)
        })
    }

    /// 指定签发者的有效验签（准出要求验签人与绑定声明的签发者一致）。
    pub fn effective_verification_by_signer(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        signer: &str,
    ) -> Option<&SignatureVerification> {
        self.verifications.iter().skip(self.verification_floor(organization,space_id,artifact_digest)).rev().find(|v| {
            v.organization == organization
                && v.space_id == space_id
                && v.artifact_digest == artifact_digest
                && v.signer == signer
                && self.verification_intact(v)
        })
    }

    /// 签名字节是否已被永久召回：该摘要上出现过这枚签名的验签记录，且该记录已被其后的
    /// 撤销失效（撤销优先于恢复——恢复不解除召回）。
    pub fn signature_recalled(&self, artifact_digest: &str, signature_digest: &str) -> bool {
        self.verifications.iter().any(|v| {
            !v.signature_digest.is_empty()
                && v.artifact_digest == artifact_digest
                && v.signature_digest == signature_digest
                && self.revocation_invalidated(v)
        })
    }

    /// 验签记录是否被其后的撤销失效（撤销发生在验签之后）。
    fn revocation_invalidated(&self, verification: &SignatureVerification) -> bool {
        self.signer_revocations.iter().any(|r| {
            r.organization == verification.organization
                && r.signer == verification.signer
                && r.action == SignerRevocationAction::Revoke
                && r.at_ms >= verification.at_ms
        })
    }

    /// 验签记录是否仍然有效：策略受控、签发者当前未撤销、且签发之后未发生过撤销。
    fn verification_intact(&self, verification: &SignatureVerification) -> bool {
        let policy_controlled = self
            .policies
            .get(&verification.policy)
            .is_some_and(|policy| policy.controlled());
        policy_controlled
            && !self.revocation_invalidated(verification)
            && !self.signer_revoked(&verification.organization, &verification.signer)
    }

    /// 制品来源准出核查：规则库必须未过期（已过期 → `expired` 拒绝）；七项绑定齐全、
    /// 未撤销且签名已验证；缺项逐项列出，任一未豁免缺项阻断。
    pub fn release_gate(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        rule_packs: &[String],
        now: u64,
    ) -> Result<ProvenanceReadinessReport, String> {
        if !is_safe_id(organization, MAX_PROVENANCE_ID_BYTES)
            || !is_safe_id(space_id, MAX_PROVENANCE_ID_BYTES)
        {
            return Err("准出核查的组织/空间 ID 非法".into());
        }
        if artifact_digest.is_empty() || artifact_digest.len() > MAX_PROVENANCE_DIGEST_BYTES {
            return Err("准出核查缺制品摘要或摘要超长".into());
        }
        // 离线规则库新鲜度：任一已过期即拒（错误含规则库 ID 与过期时间）
        let mut pack_statuses = Vec::new();
        for key in rule_packs {
            let Some(pack) = self.rule_packs.get(key) else {
                return Err(format!("规则库不存在: {key}"));
            };
            if pack.valid_until_ms <= now {
                return Err(format!(
                    "{AUDIT_LABEL_PROVENANCE_EXPIRED}: 离线规则库 {key} 已过期（有效期至 {} ≤ 现在 {now}），要求新鲜证据的准出被拒——须先更新规则库再准出",
                    pack.valid_until_ms
                ));
            }
            pack_statuses.push(RulePackStatus {
                pack_id: pack.pack_id.clone(),
                version: pack.version.clone(),
                valid_until_ms: pack.valid_until_ms,
                at_ms: pack.at_ms,
                expired: false,
            });
        }
        let binding = self
            .bindings
            .values()
            .filter(|b| {
                b.organization == organization
                    && b.space_id == space_id
                    && b.artifact_digest == artifact_digest
            })
            .max_by_key(|b| (b.at_ms, b.binding_id.as_str()))
            .cloned();
        let mut gaps: Vec<ProvenanceGap> = Vec::new();
        let mut signer_revoked = false;
        match &binding {
            None => {
                for (requirement, label) in [
                    (GAP_ARTIFACT_DIGEST, "制品摘要"),
                    (GAP_SOURCE_COMMIT, "源提交"),
                    (GAP_DEPENDENCIES, "依赖列表"),
                    (GAP_BUILD_ENV, "构建环境"),
                    (GAP_TOOL_IDENTITY, "工具身份"),
                    (GAP_SIGNER, "签发者"),
                    (GAP_REVOCATION_STATUS, "撤销状态"),
                ] {
                    gaps.push(ProvenanceGap {
                        requirement: requirement.to_string(),
                        detail: format!(
                            "制品 {artifact_digest} 在空间 {space_id} 无来源绑定：{label}未绑定"
                        ),
                        waived_by: None,
                    });
                }
            }
            Some(bound) => {
                if let Some(last) = self
                    .signer_revocations
                    .iter()
                    .rev()
                    .find(|r| r.organization == organization && r.signer == bound.signer)
                    .filter(|r| r.action == SignerRevocationAction::Revoke)
                {
                    signer_revoked = true;
                    gaps.push(ProvenanceGap {
                        requirement: GAP_REVOCATION_STATUS.to_string(),
                        detail: format!(
                            "签发者 {} 已撤销（操作人 {}，时刻 {}，原因 {}）——其历史签名与证据不再有效",
                            bound.signer, last.by, last.at_ms, last.reason
                        ),
                        waived_by: None,
                    });
                }
            }
        }
        // 签名证据：已绑定时要求有效验签由**绑定声明的签发者**作出（签发者绑定须有证据
        // 支撑）；签发者不符产生不可豁免缺项；完全没有有效验签则是签名验证缺项。
        let mut signature_verified = false;
        match &binding {
            None => {
                signature_verified = self
                    .effective_verification(organization, space_id, artifact_digest)
                    .is_some();
                if !signature_verified {
                    gaps.push(ProvenanceGap {
                        requirement: GAP_SIGNATURE_VERIFICATION.to_string(),
                        detail: format!(
                            "制品 {artifact_digest} 没有有效验签记录（须经受控策略与受控信任根验签通过；签发者撤销或策略未受控的验签不生效）"
                        ),
                        waived_by: None,
                    });
                }
            }
            Some(bound) => {
                if self
                    .effective_verification_by_signer(organization, space_id, artifact_digest, &bound.signer)
                    .is_some()
                {
                    signature_verified = true;
                } else if let Some(other) =
                    self.effective_verification(organization, space_id, artifact_digest)
                {
                    gaps.push(ProvenanceGap {
                        requirement: GAP_SIGNER_MISMATCH.to_string(),
                        detail: format!(
                            "绑定的签发者 {} 没有有效验签记录；该摘要的有效验签由 {} 作出（验签 {}）——签发者绑定无证据支撑，不予准出",
                            bound.signer, other.signer, other.verification_id
                        ),
                        waived_by: None,
                    });
                } else {
                    gaps.push(ProvenanceGap {
                        requirement: GAP_SIGNATURE_VERIFICATION.to_string(),
                        detail: format!(
                            "制品 {artifact_digest} 没有有效验签记录（须经受控策略与受控信任根验签通过；签发者撤销或策略未受控的验签不生效）"
                        ),
                        waived_by: None,
                    });
                }
            }
        }
        // 例外审批（4.03）：只可豁免来源绑定类缺项；未过期才豁免，过期不豁免并注明
        for gap in gaps.iter_mut() {
            if !WAIVABLE_REQUIREMENTS.contains(&gap.requirement.as_str()) {
                continue;
            }
            let exception = self
                .exceptions
                .values()
                .filter(|e| {
                    e.organization == organization
                        && e.space_id == space_id
                        && e.artifact_digest == artifact_digest
                        && e.requirement == gap.requirement
                })
                .max_by_key(|e| (e.at_ms, e.exception_id.as_str()));
            match exception {
                Some(e) if e.valid_until_ms > now => {
                    gap.waived_by = Some(ExceptionWaiver {
                        exception_id: e.exception_id.clone(),
                        approved_by: e.approved_by.clone(),
                        valid_until_ms: e.valid_until_ms,
                    });
                }
                Some(e) => {
                    gap.detail.push_str(&format!(
                        "（例外 {} 已过期：截止 {} ≤ 现在 {now}，过期不豁免）",
                        e.exception_id, e.valid_until_ms
                    ));
                }
                None => {}
            }
        }
        let changes: Vec<ProvenanceChangeRecord> = match &binding {
            Some(bound) => self
                .changes_for_artifact(&bound.artifact_id)
                .into_iter()
                .cloned()
                .collect(),
            None => self
                .changes_for_digest(artifact_digest)
                .into_iter()
                .cloned()
                .collect(),
        };
        let passed = gaps.iter().all(|gap| gap.waived_by.is_some());
        Ok(ProvenanceReadinessReport {
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            artifact_digest: artifact_digest.to_string(),
            binding,
            gaps,
            signature_verified,
            signer_revoked,
            rule_packs: pack_statuses,
            changes,
            passed,
        })
    }

    /// SBOM 衔接：绑定的每个依赖都须在 SBOM 清单内，输出源提交/构建环境/依赖/签名关联。
    pub fn sbom_link(
        &self,
        sbom: &SbomDocument,
        binding: &ProvenanceBinding,
    ) -> Result<SbomProvenanceLink, String> {
        if sbom.space_id != binding.space_id {
            return Err(format!(
                "SBOM 空间 {} 与来源绑定空间 {} 不一致，拒绝衔接",
                sbom.space_id, binding.space_id
            ));
        }
        let mut dependencies = Vec::new();
        for dep in &binding.dependencies {
            if !sbom
                .components
                .iter()
                .any(|c| c.name == dep.name && c.version == dep.version)
            {
                return Err(format!(
                    "依赖 {}@{} 不在 SBOM 清单内（来源绑定与 SBOM 不一致）",
                    dep.name, dep.version
                ));
            }
            dependencies.push(dep.name.clone());
        }
        dependencies.sort();
        dependencies.dedup();
        Ok(SbomProvenanceLink {
            space_id: binding.space_id.clone(),
            artifact_id: binding.artifact_id.clone(),
            artifact_digest: binding.artifact_digest.clone(),
            source_commit: binding.source_commit.clone(),
            build_env: binding.build_env.clone(),
            dependencies,
            tool: binding.tool.clone(),
            signer: binding.signer.clone(),
            signature_verified: self
                .effective_verification(
                    &binding.organization,
                    &binding.space_id,
                    &binding.artifact_digest,
                )
                .is_some(),
            signer_revoked: self.signer_revoked(&binding.organization, &binding.signer),
        })
    }

    /// 该制品的变更轨迹（按制品 ID）。
    pub fn changes_for_artifact(&self, artifact_id: &str) -> Vec<&ProvenanceChangeRecord> {
        self.changes.iter().filter(|c| c.artifact_id == artifact_id).collect()
    }

    /// 该来源摘要上的变更记录（按变更后的制品摘要复核）。
    pub fn changes_for_digest(&self, artifact_digest: &str) -> Vec<&ProvenanceChangeRecord> {
        self.changes.iter().filter(|c| c.artifact_digest == artifact_digest).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::assets::{AssetKind, AssetRecord};
    use crate::ontology::build_sbom;
    use ring::signature::KeyPair as _;

    /// RFC 8032 测试向量种子（公开测试密钥，作不透明测试标识；不是任何真实信任根）
    const SEED_A: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const SEED_B: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];

    /// 固定测试密钥对（不透明测试标识）。
    fn keypair(seed: &[u8; 32]) -> (String, ring::signature::Ed25519KeyPair) {
        let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
        let public = encode_hex(pair.public_key().as_ref());
        (public, pair)
    }

    fn sign(pair: &ring::signature::Ed25519KeyPair, message: &str) -> String {
        encode_hex(pair.sign(message.as_bytes()).as_ref())
    }

    fn tool(vendor: &str, tool_id: &str, version: &str) -> ToolIdentity {
        ToolIdentity { vendor: vendor.into(), tool_id: tool_id.into(), version: version.into() }
    }

    fn dep(name: &str, version: &str, digest: &str) -> ProvenanceDependency {
        ProvenanceDependency { name: name.into(), version: version.into(), digest: digest.into() }
    }

    fn env() -> BuildEnvironment {
        BuildEnvironment {
            toolchain: "rustc-1.83".into(),
            target: "aarch64-unknown-linux-gnu".into(),
            env_id: "ci-runner-7".into(),
        }
    }

    fn binding(id: &str, digest: &str, commit: &str, tool_id: ToolIdentity, signer: &str) -> ProvenanceBinding {
        ProvenanceBinding {
            binding_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_id: "app-edge".into(),
            artifact_digest: digest.into(),
            source_commit: commit.into(),
            dependencies: vec![dep("libcore", "1.2.0", "dep-digest-1")],
            build_env: env(),
            tool: tool_id,
            signer: signer.into(),
            registered_by: "alice".into(),
            at_ms: 1_000,
        }
    }

    fn policy(id: &str, version: &str, roots: Vec<TrustRoot>, signers: &[&str]) -> SignaturePolicyRecord {
        SignaturePolicyRecord {
            policy_id: id.into(),
            version: version.into(),
            algorithm: SignatureAlgorithm::Ed25519,
            trust_roots: roots,
            required_signers: signers.iter().map(|s| s.to_string()).collect(),
            status: PolicyStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 1_000,
        }
    }

    fn root(id: &str, public_key: &str) -> TrustRoot {
        TrustRoot { root_id: id.into(), public_key: public_key.into() }
    }

    /// 完整就绪的存储：工具已登记、策略受控、绑定已登记、验签通过、规则库未过期。
    fn ready_store() -> (ProvenanceStore, String) {
        let digest = "sha256:artifact-a";
        (signed_product(digest, "commit-aaa"), digest.into())
    }

    pub(crate) fn reverify_product(store:&mut ProvenanceStore,digest:&str,at:u64) {
        let (_, pair)=keypair(&SEED_A);
        let submission=SignatureSubmission {algorithm:"ed25519".into(),trust_root:"root-a".into(),
            signer:"signer-1".into(),signature:sign(&pair,digest)};
        store.verify_signature("ver-2","alpha","proj-a",digest,"sig-pol","1",&submission,"erin",at).unwrap();
    }

    pub(crate) fn signed_product(digest: &str, commit: &str) -> ProvenanceStore {
        let (public_a, pair_a) = keypair(&SEED_A);
        let mut store = ProvenanceStore::default();
        store.register_tool(tool("acme", "builder", "2.0")).unwrap();
        store
            .register_policy(policy("sig-pol", "1", vec![root("root-a", &public_a)], &["signer-1"]))
            .unwrap();
        store.control_policy("sig-pol", "1", "carol", 1_100).unwrap();
        store
            .register_binding(binding("bind-1", digest, commit, tool("acme", "builder", "2.0"), "signer-1"))
            .unwrap();
        let submission = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, digest),
        };
        store
            .verify_signature("ver-1", "alpha", "proj-a", digest, "sig-pol", "1", &submission, "erin", 1_200)
            .unwrap();
        store
            .set_rule_pack(RulePack {
                pack_id: "rules-gjb".into(),
                version: "2024".into(),
                valid_until_ms: 9_000,
                registered_by: "alice".into(),
                at_ms: 1_300,
            })
            .unwrap();
        store
    }

    /// 6.15：七项齐全 + 未撤销 + 验签通过才准出；缺绑定时七项逐项列为缺项并阻断。
    #[test]
    fn provenance_gate_requires_all_bindings_and_blocks_on_gaps() {
        let (store, digest) = ready_store();
        let packs = vec![ProvenanceStore::key("rules-gjb", "2024")];
        let report = store.release_gate("alpha", "proj-a", &digest, &packs, 2_000).unwrap();
        assert!(report.gaps.is_empty(), "七项齐全且验签通过不得有缺项: {:?}", report.gaps);
        assert!(report.passed && report.signature_verified && !report.signer_revoked);
        assert!(report.binding.is_some());
        assert_eq!(report.rule_packs.len(), 1);
        assert!(!report.rule_packs[0].expired);

        // 缺绑定：七项逐项列出，任一缺失阻断（撤销状态与签名验证不可豁免）
        let bare = store.release_gate("alpha", "proj-a", "sha256:unknown", &packs, 2_000).unwrap();
        let requirements: Vec<&str> = bare.gaps.iter().map(|g| g.requirement.as_str()).collect();
        assert_eq!(
            requirements,
            vec![
                GAP_ARTIFACT_DIGEST,
                GAP_SOURCE_COMMIT,
                GAP_DEPENDENCIES,
                GAP_BUILD_ENV,
                GAP_TOOL_IDENTITY,
                GAP_SIGNER,
                GAP_REVOCATION_STATUS,
                GAP_SIGNATURE_VERIFICATION,
            ],
            "缺项须逐项列出: {requirements:?}"
        );
        assert!(bare.gaps.iter().all(|g| g.waived_by.is_none()));
        assert!(!bare.passed && !bare.signature_verified);

        // 入库闸门：绑定不齐全拒绝登记（缺依赖 / 缺提交 / 依赖未排序）
        let mut store = ProvenanceStore::default();
        store.register_tool(tool("acme", "builder", "2.0")).unwrap();
        let mut partial = binding("bind-x", "sha256:x", "commit-x", tool("acme", "builder", "2.0"), "signer-1");
        partial.dependencies = vec![];
        assert!(store.register_binding(partial).is_err(), "缺依赖拒绝登记");
        let mut no_commit = binding("bind-y", "sha256:y", "  ", tool("acme", "builder", "2.0"), "signer-1");
        no_commit.source_commit = "   ".into();
        assert!(store.register_binding(no_commit).is_err(), "缺源提交拒绝登记");
        let mut unsorted = binding("bind-z", "sha256:z", "commit-z", tool("acme", "builder", "2.0"), "signer-1");
        unsorted.dependencies = vec![dep("zeta", "1.0", "d"), dep("alpha", "1.0", "d")];
        assert!(store.register_binding(unsorted).is_err(), "依赖列表须升序");
        assert!(store.bindings.is_empty(), "被拒绑定不得入档");
        // 工具身份须先登记（工具身份是数据）
        let unknown_tool = binding("bind-u", "sha256:u", "commit-u", tool("other", "builder", "9.9"), "signer-1");
        let err = store.register_binding(unknown_tool).unwrap_err();
        assert!(err.contains("工具身份"), "未登记工具身份拒绝: {err}");
        // 绑定 ID 幂等；同一（组织/空间/摘要）不得绑两次
        store
            .register_binding(binding("bind-1", "sha256:a", "commit-a", tool("acme", "builder", "2.0"), "signer-1"))
            .unwrap();
        assert!(store
            .register_binding(binding("bind-1", "sha256:b", "commit-b", tool("acme", "builder", "2.0"), "signer-1"))
            .is_err());
        assert!(store
            .register_binding(binding("bind-2", "sha256:a", "commit-b", tool("acme", "builder", "2.0"), "signer-1"))
            .is_err(), "同一摘要不得重复绑定");
    }

    /// 验签（ring Ed25519）：真签名通过；坏签名、错密钥、未知算法、未受控策略、
    /// 未受控信任根、非必需签名者一律拒绝——未经验证的签名保持拒绝。
    #[test]
    fn signature_verification_accepts_only_controlled_policy_and_valid_signature() {
        let (public_a, pair_a) = keypair(&SEED_A);
        let (public_b, pair_b) = keypair(&SEED_B);
        let digest = "sha256:artifact-v";
        let good = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, digest),
        };
        let mut store = ProvenanceStore::default();
        store
            .register_policy(policy("sig-pol", "1", vec![root("root-a", &public_a)], &["signer-1"]))
            .unwrap();

        // 草稿策略不生效
        let err = store
            .verify_signature("ver-draft", "alpha", "proj-a", digest, "sig-pol", "1", &good, "erin", 1_100)
            .unwrap_err();
        assert!(err.contains("未受控"), "草稿策略拒绝验签: {err}");
        assert!(store.verifications.is_empty(), "被拒验签不得入档");

        store.control_policy("sig-pol", "1", "carol", 1_200).unwrap();
        assert!(store.control_policy("sig-pol", "1", "carol", 1_300).is_err(), "已受控拒绝重复批准");

        // 未知算法
        let mut unknown_algo = good.clone();
        unknown_algo.algorithm = "rsa-pss".into();
        let err = store
            .verify_signature("ver-algo", "alpha", "proj-a", digest, "sig-pol", "1", &unknown_algo, "erin", 1_300)
            .unwrap_err();
        assert!(err.contains("未知签名算法"), "{err}");

        // 信任根未受控（不在受控策略的信任根集合内）
        let mut untrusted = good.clone();
        untrusted.trust_root = "root-evil".into();
        let err = store
            .verify_signature("ver-root", "alpha", "proj-a", digest, "sig-pol", "1", &untrusted, "erin", 1_300)
            .unwrap_err();
        assert!(err.contains("信任根"), "{err}");

        // 非必需签名者
        let mut stranger = good.clone();
        stranger.signer = "signer-9".into();
        let err = store
            .verify_signature("ver-signer", "alpha", "proj-a", digest, "sig-pol", "1", &stranger, "erin", 1_300)
            .unwrap_err();
        assert!(err.contains("必需签名者"), "{err}");

        // 坏签名（篡改摘要）与错密钥（B 的密钥对 A 的摘要签名）
        let err = store
            .verify_signature("ver-bad", "alpha", "proj-a", "sha256:tampered", "sig-pol", "1", &good, "erin", 1_300)
            .unwrap_err();
        assert!(err.contains("未通过"), "{err}");
        let wrong_key = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_b, digest),
        };
        assert!(store
            .verify_signature("ver-wrongkey", "alpha", "proj-a", digest, "sig-pol", "1", &wrong_key, "erin", 1_300)
            .is_err(), "错密钥必须拒绝");
        // 策略里登记的是 B 的公钥、提交 A 的签名：受控根内容决定验签结果
        store
            .register_policy(policy("sig-pol-b", "1", vec![root("root-b", &public_b)], &["signer-1"]))
            .unwrap();
        store.control_policy("sig-pol-b", "1", "carol", 1_350).unwrap();
        let mismatched = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-b".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, digest),
        };
        assert!(store
            .verify_signature("ver-mismatch", "alpha", "proj-a", digest, "sig-pol-b", "1", &mismatched, "erin", 1_400)
            .is_err());
        assert!(store.verifications.is_empty(), "全部被拒验签不得入档");

        // 真签名通过并入档；验签 ID 幂等
        let record = store
            .verify_signature("ver-ok", "alpha", "proj-a", digest, "sig-pol", "1", &good, "erin", 1_500)
            .unwrap();
        assert_eq!(record.signer, "signer-1");
        assert_eq!(record.trust_root, "root-a");
        assert_eq!(record.policy, "sig-pol@1");
        assert!(store
            .verify_signature("ver-ok", "alpha", "proj-a", digest, "sig-pol", "1", &good, "erin", 1_600)
            .is_err(), "验签 ID 幂等");
        assert_eq!(store.verifications.len(), 1);
        assert!(store.effective_verification("alpha", "proj-a", digest).is_some());
        assert!(store.effective_verification("alpha", "proj-a", "sha256:other").is_none());

        // 策略登记校验：登记态必须草稿、信任根非空、签名者非空
        let mut self_controlled = policy("sig-x", "1", vec![root("root-a", &public_a)], &["signer-1"]);
        self_controlled.status = PolicyStatus::Controlled { by: "carol".into(), at_ms: 1_000 };
        assert!(store.register_policy(self_controlled).is_err());
        assert!(store.register_policy(policy("sig-y", "1", vec![], &["signer-1"])).is_err());
        assert!(store.register_policy(policy("sig-z", "1", vec![root("root-a", &public_a)], &[])).is_err());
        assert!(store.register_policy(policy("sig-pol", "1", vec![root("root-a", &public_a)], &["signer-1"])).is_err());
    }

    /// 签发者撤销：撤销后其历史签名失效、准出阻断；恢复（重新审签）保留全部历史版本。
    #[test]
    fn revoked_signer_invalidates_history_and_reinstatement_keeps_versions() {
        let (mut store, digest) = ready_store();
        let packs = vec![ProvenanceStore::key("rules-gjb", "2024")];
        assert!(store.release_gate("alpha", "proj-a", &digest, &packs, 2_000).unwrap().passed);

        // 撤销签发者：历史签名不再有效、准出阻断；重复撤销拒绝
        store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Revoke,
                reason: "密钥泄露".into(),
                by: "carol".into(),
                at_ms: 2_100,
            })
            .unwrap();
        assert!(store.signer_revoked("alpha", "signer-1"));
        assert!(!store.signer_revoked("beta", "signer-1"), "撤销按组织隔离");
        assert!(store.effective_verification("alpha", "proj-a", &digest).is_none(), "撤销后历史验签不再有效");
        let report = store.release_gate("alpha", "proj-a", &digest, &packs, 2_200).unwrap();
        assert!(!report.passed && report.signer_revoked && !report.signature_verified);
        let requirements: Vec<&str> = report.gaps.iter().map(|g| g.requirement.as_str()).collect();
        assert!(requirements.contains(&GAP_REVOCATION_STATUS), "{requirements:?}");
        assert!(requirements.contains(&GAP_SIGNATURE_VERIFICATION), "{requirements:?}");
        assert!(store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Revoke,
                reason: "再撤".into(),
                by: "carol".into(),
                at_ms: 2_300,
            })
            .is_err(), "同态重复撤销拒绝");
        // 撤销态下新验签同样被拒
        let (public_a, pair_a) = keypair(&SEED_A);
        let _ = public_a;
        let submission = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, &digest),
        };
        let err = store
            .verify_signature("ver-revoked", "alpha", "proj-a", &digest, "sig-pol", "1", &submission, "erin", 2_400)
            .unwrap_err();
        assert!(err.contains("撤销"), "{err}");

        // 恢复（重新审签）：历史版本保留，旧验签记录仍在
        store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Reinstate,
                reason: "重新审签通过".into(),
                by: "carol".into(),
                at_ms: 2_500,
            })
            .unwrap();
        assert!(!store.signer_revoked("alpha", "signer-1"));
        assert_eq!(store.signer_revocations.len(), 2, "撤销与恢复都保留在台账");
        assert_eq!(store.verifications.len(), 1, "历史验签记录不被覆盖");
        // 恢复后须重新审签：原验签记录（撤销前）不复活
        assert!(store.effective_verification("alpha", "proj-a", &digest).is_none());
        assert!(store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Reinstate,
                reason: "再恢复".into(),
                by: "carol".into(),
                at_ms: 2_600,
            })
            .is_err(), "未撤销不得恢复");
        // 撤销后恢复：同一份旧签名被永久召回——撤销对**签名本身**持久生效，恢复签发者
        // 不得让旧签名字节复活
        let recalled = store
            .verify_signature("ver-2", "alpha", "proj-a", &digest, "sig-pol", "1", &submission, "erin", 2_700)
            .unwrap_err();
        assert!(recalled.contains("召回"), "{recalled}");
        assert_eq!(store.verifications.len(), 1, "被召回的签名不得入新档");
        assert!(!store.release_gate("alpha", "proj-a", &digest, &packs, 2_800).unwrap().passed);
        // 换发新密钥后的新签名才可重新审签（策略新版本只信任新根）
        let (public_b, pair_b) = keypair(&SEED_B);
        store
            .register_policy(policy("sig-pol", "2", vec![root("root-b", &public_b)], &["signer-1"]))
            .unwrap();
        store.control_policy("sig-pol", "2", "carol", 2_750).unwrap();
        let fresh = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-b".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_b, &digest),
        };
        store
            .verify_signature("ver-2", "alpha", "proj-a", &digest, "sig-pol", "2", &fresh, "erin", 2_800)
            .unwrap();
        assert_eq!(store.verifications.len(), 2, "重新审签保留历史版本");
        assert!(store.release_gate("alpha", "proj-a", &digest, &packs, 2_900).unwrap().passed);
        // 从未撤销的签发者不可恢复
        assert!(store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-2".into(),
                action: SignerRevocationAction::Reinstate,
                reason: "x".into(),
                by: "carol".into(),
                at_ms: 2_900,
            })
            .is_err());
    }

    /// I-3 回归：撤销时召回的签名**永久失效**——恢复签发者、并已有新的有效验签后，
    /// 同一份旧签名字节（换任意新验签 ID、换策略版本）仍然被拒。
    #[test]
    fn recalled_signature_stays_invalid_even_after_a_fresh_verification() {
        let (mut store, digest) = ready_store();
        let packs = vec![ProvenanceStore::key("rules-gjb", "2024")];
        let (_public_a, pair_a) = keypair(&SEED_A);
        let (public_b, pair_b) = keypair(&SEED_B);
        let old = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, &digest),
        };
        store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Revoke,
                reason: "密钥泄露".into(),
                by: "carol".into(),
                at_ms: 2_100,
            })
            .unwrap();
        store
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Reinstate,
                reason: "换发新密钥".into(),
                by: "carol".into(),
                at_ms: 2_200,
            })
            .unwrap();
        assert!(!store.signer_revoked("alpha", "signer-1"));

        // 恢复后：同一份旧签名（新的验签 ID）被拒——撤销对签名本身持久生效
        let err = store
            .verify_signature("ver-old-again", "alpha", "proj-a", &digest, "sig-pol", "1", &old, "erin", 2_300)
            .unwrap_err();
        assert!(err.contains("召回"), "{err}");
        assert!(store.verifications.iter().all(|v| v.verification_id != "ver-old-again"));
        assert!(!store.release_gate("alpha", "proj-a", &digest, &packs, 2_400).unwrap().passed);

        // 换发新密钥（策略新版本只信任新根）后，新签名可以重新审签
        store
            .register_policy(policy("sig-pol", "2", vec![root("root-b", &public_b)], &["signer-1"]))
            .unwrap();
        store.control_policy("sig-pol", "2", "carol", 2_450).unwrap();
        let fresh = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-b".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_b, &digest),
        };
        store
            .verify_signature("ver-fresh", "alpha", "proj-a", &digest, "sig-pol", "2", &fresh, "erin", 2_500)
            .unwrap();
        assert!(store.release_gate("alpha", "proj-a", &digest, &packs, 2_600).unwrap().passed);

        // 已有新的有效验签后，旧签名字节仍被拒（召回不因后续验签而解除）
        for (verification_id, policy_version, trust_root) in [
            ("ver-old-again-2", "1", "root-a"),
            ("ver-old-again-3", "2", "root-b"),
        ] {
            let resubmit = SignatureSubmission {
                trust_root: trust_root.into(),
                ..old.clone()
            };
            let err = store
                .verify_signature(
                    verification_id,
                    "alpha",
                    "proj-a",
                    &digest,
                    "sig-pol",
                    policy_version,
                    &resubmit,
                    "erin",
                    2_700,
                )
                .unwrap_err();
            assert!(err.contains("召回"), "{verification_id}: {err}");
        }
    }

    /// I-6 回归：准出要求有效验签由**绑定里声明的签发者**作出；验签人另有其人时
    /// 产生不可豁免缺项（签发者绑定无证据支撑），改由绑定签发者验签后才准出。
    #[test]
    fn release_gate_requires_verification_by_the_bound_signer() {
        let (public_a, pair_a) = keypair(&SEED_A);
        let (public_b, pair_b) = keypair(&SEED_B);
        let digest = "sha256:artifact-mismatch";
        let mut store = ProvenanceStore::default();
        store.register_tool(tool("acme", "builder", "2.0")).unwrap();
        store
            .register_policy(policy(
                "sig-pol",
                "1",
                vec![root("root-a", &public_a), root("root-b", &public_b)],
                &["signer-1", "signer-2"],
            ))
            .unwrap();
        store.control_policy("sig-pol", "1", "carol", 1_100).unwrap();
        // 绑定声明签发者 signer-2
        store
            .register_binding(binding("bind-m", digest, "commit-m", tool("acme", "builder", "2.0"), "signer-2"))
            .unwrap();
        // 但验签由 signer-1 作出（同一摘要、同一受控策略、策略允许的签发者）
        let by_other = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-a".into(),
            signer: "signer-1".into(),
            signature: sign(&pair_a, digest),
        };
        store
            .verify_signature("ver-other", "alpha", "proj-a", digest, "sig-pol", "1", &by_other, "erin", 1_200)
            .unwrap();
        let report = store.release_gate("alpha", "proj-a", digest, &[], 1_300).unwrap();
        assert!(!report.passed, "验签签发者与绑定签发者不符不得准出: {:?}", report.gaps);
        assert!(!report.signature_verified, "绑定签发者的签名未获验证");
        let gap = report
            .gaps
            .iter()
            .find(|g| g.requirement == "binding:signer_mismatch")
            .expect("须给出签发者不符缺项");
        assert!(gap.waived_by.is_none(), "签发者不符缺项不可豁免");
        assert!(gap.detail.contains("signer-2") && gap.detail.contains("signer-1"), "{}", gap.detail);
        // 该缺项不可豁免：例外登记被拒
        let err = store
            .register_exception(ProvenanceException {
                exception_id: "exc-mismatch".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                requirement: "binding:signer_mismatch".into(),
                reason: "x".into(),
                approved_by: "carol".into(),
                valid_until_ms: 9_000,
                at_ms: 1_400,
            })
            .unwrap_err();
        assert!(err.contains("不可豁免"), "{err}");
        // 由绑定签发者 signer-2 验签后准出
        let by_bound = SignatureSubmission {
            algorithm: "ed25519".into(),
            trust_root: "root-b".into(),
            signer: "signer-2".into(),
            signature: sign(&pair_b, digest),
        };
        store
            .verify_signature("ver-bound", "alpha", "proj-a", digest, "sig-pol", "1", &by_bound, "erin", 1_500)
            .unwrap();
        let report = store.release_gate("alpha", "proj-a", digest, &[], 1_600).unwrap();
        assert!(report.passed && report.signature_verified, "{:?}", report.gaps);
    }

    /// 离线规则库过期：查询面显示过期；已过期规则库使要求新鲜证据的准出被拒（`expired`，
    /// 错误含规则库 ID 与过期时间）；登记时已过期拒绝。
    #[test]
    fn expired_rule_pack_is_shown_and_blocks_fresh_evidence_gate() {
        let (mut store, digest) = ready_store();
        let packs = vec![ProvenanceStore::key("rules-gjb", "2024")];

        // 查询面：未过期标志可见
        let listing = store.rule_pack_listing(2_000);
        assert_eq!(listing.len(), 1);
        assert!(!listing[0].expired);
        assert_eq!(listing[0].valid_until_ms, 9_000);
        assert!(store.release_gate("alpha", "proj-a", &digest, &packs, 2_000).unwrap().passed);

        // 有效期截止 == now 即过期（严格大于）
        store
            .set_rule_pack(RulePack {
                pack_id: "rules-old".into(),
                version: "1".into(),
                valid_until_ms: 5_000,
                registered_by: "alice".into(),
                at_ms: 1_400,
            })
            .unwrap();
        let listing = store.rule_pack_listing(5_000);
        assert!(listing.iter().any(|p| p.pack_id == "rules-old" && p.expired), "过期标志必须可见: {listing:?}");
        let err = store
            .release_gate("alpha", "proj-a", &digest, &[ProvenanceStore::key("rules-old", "1")], 5_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED), "过期拒绝以 expired 开头: {err}");
        assert!(err.contains("rules-old@1") && err.contains("5000"), "错误含规则库 ID 与过期时间: {err}");
        // 未过期时同一规则库照常通过
        assert!(store
            .release_gate("alpha", "proj-a", &digest, &[ProvenanceStore::key("rules-old", "1")], 4_999)
            .unwrap()
            .passed);
        // 未知规则库显式失败
        assert!(store
            .release_gate("alpha", "proj-a", &digest, &[ProvenanceStore::key("nope", "1")], 2_000)
            .is_err());

        // 登记时已过期拒绝（不允许把死规则库放进台账冒充在档）；键幂等
        let err = store
            .set_rule_pack(RulePack {
                pack_id: "rules-dead".into(),
                version: "1".into(),
                valid_until_ms: 1_400,
                registered_by: "alice".into(),
                at_ms: 1_400,
            })
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED), "{err}");
        assert!(store
            .set_rule_pack(RulePack {
                pack_id: "rules-gjb".into(),
                version: "2024".into(),
                valid_until_ms: 9_999,
                registered_by: "alice".into(),
                at_ms: 1_500,
            })
            .is_err(), "规则库键幂等");
        // 多规则库：任一过期即拒
        assert!(store
            .release_gate(
                "alpha",
                "proj-a",
                &digest,
                &[ProvenanceStore::key("rules-gjb", "2024"), ProvenanceStore::key("rules-old", "1")],
                5_000,
            )
            .is_err());
    }

    /// 2.08 工具替换一致性：同一检查在两种工具身份（不同 vendor）下输出同构结果，
    /// 不对任何 vendor 特判。
    #[test]
    fn tool_replacement_keeps_permissions_audit_shape_and_errors_identical() {
        let run = |vendor: &str, tool_id: &str, version: &str| -> (ProvenanceReadinessReport, Vec<String>, String) {
            let (public_a, pair_a) = keypair(&SEED_A);
            let digest = "sha256:artifact-t";
            let mut store = ProvenanceStore::default();
            store.register_tool(tool(vendor, tool_id, version)).unwrap();
            store
                .register_policy(policy("sig-pol", "1", vec![root("root-a", &public_a)], &["signer-1"]))
                .unwrap();
            store.control_policy("sig-pol", "1", "carol", 1_100).unwrap();
            let changes = store
                .register_binding(binding("bind-1", digest, "commit-a", tool(vendor, tool_id, version), "signer-1"))
                .unwrap();
            let submission = SignatureSubmission {
                algorithm: "ed25519".into(),
                trust_root: "root-a".into(),
                signer: "signer-1".into(),
                signature: sign(&pair_a, digest),
            };
            store
                .verify_signature("ver-1", "alpha", "proj-a", digest, "sig-pol", "1", &submission, "erin", 1_200)
                .unwrap();
            let report = store
                .release_gate("alpha", "proj-a", digest, &[], 2_000)
                .unwrap();
            // 同一失败在两种工具身份下给出同构错误（错误码形态：同一前缀与同一缺项集合）
            let missing = store
                .release_gate("alpha", "proj-a", "sha256:none", &[], 2_000)
                .unwrap();
            let gap_labels: Vec<String> = missing.gaps.iter().map(|g| g.requirement.clone()).collect();
            let err = store
                .register_binding(binding("bind-dup", digest, "commit-b", tool(vendor, tool_id, version), "signer-1"))
                .unwrap_err();
            let err_shape = err.split(':').next().unwrap_or_default().to_string();
            (
                report,
                gap_labels,
                format!("{err_shape}|{}", changes.len()),
            )
        };
        let (report_a, gaps_a, err_a) = run("acme", "builder", "2.0");
        let (report_b, gaps_b, err_b) = run("globex", "packer", "9.1");
        assert!(report_a.passed && report_b.passed, "两种工具身份下同一检查同构通过");
        assert_eq!(report_a.gaps, report_b.gaps);
        assert_eq!(report_a.signature_verified, report_b.signature_verified);
        assert_eq!(report_a.signer_revoked, report_b.signer_revoked);
        assert_eq!(gaps_a, gaps_b, "缺项集合与顺序一致");
        assert_eq!(err_a, err_b, "同构错误（同一失败原因、同一变更条数）");
        // 制品格式一致：报告只差工具身份这一数据字段
        assert_ne!(report_a.binding.as_ref().unwrap().tool, report_b.binding.as_ref().unwrap().tool);
        assert_eq!(report_a.binding.as_ref().unwrap().tool.vendor, "acme");
        assert_eq!(report_b.binding.as_ref().unwrap().tool.vendor, "globex");
    }

    /// 4.03：每次变更（提交/依赖/环境/工具/签发者）落变更记录并可按来源摘要复核。
    #[test]
    fn every_binding_change_is_recorded_and_reviewable_by_digest() {
        let (mut store, digest) = ready_store();
        assert!(store.changes_for_artifact("app-edge").is_empty(), "首次绑定无变更");

        // 新一轮构建：提交、依赖、环境、工具、签发者全变
        let mut next = binding("bind-2", "sha256:artifact-b", "commit-bbb", tool("globex", "packer", "9.1"), "signer-2");
        next.dependencies = vec![dep("libcore", "1.3.0", "dep-digest-2"), dep("libnet", "0.4.1", "dep-digest-3")];
        next.build_env = BuildEnvironment {
            toolchain: "rustc-1.84".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            env_id: "ci-runner-8".into(),
        };
        next.at_ms = 2_000;
        store.register_tool(tool("globex", "packer", "9.1")).unwrap();
        let changes = store.register_binding(next).unwrap();
        let fields: Vec<&str> = changes.iter().map(|c| c.field.as_label()).collect();
        assert_eq!(
            fields,
            vec!["source_commit", "dependencies", "build_env", "tool", "signer"],
            "五个变更面逐项落记录: {fields:?}"
        );
        assert!(changes.iter().all(|c| c.artifact_digest == "sha256:artifact-b"
            && c.previous_digest == digest
            && c.artifact_id == "app-edge"
            && c.by == "alice"));
        assert_eq!(store.changes_for_artifact("app-edge").len(), 5);
        assert_eq!(store.changes_for_digest("sha256:artifact-b").len(), 5, "按来源摘要复核");
        assert!(store.changes_for_digest(&digest).is_empty());
        assert_eq!(store.changes.len(), 5);

        // 只变提交：只落一条变更
        let mut third = binding("bind-3", "sha256:artifact-c", "commit-ccc", tool("globex", "packer", "9.1"), "signer-2");
        third.dependencies = vec![dep("libcore", "1.3.0", "dep-digest-2"), dep("libnet", "0.4.1", "dep-digest-3")];
        third.build_env = BuildEnvironment {
            toolchain: "rustc-1.84".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            env_id: "ci-runner-8".into(),
        };
        third.at_ms = 3_000;
        let changes = store.register_binding(third).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].field, ProvenanceField::SourceCommit);
        assert_eq!(changes[0].change_id, "bind-3#source_commit");
        // 准出报告带该制品的变更轨迹
        let report = store.release_gate("alpha", "proj-a", "sha256:artifact-c", &[], 3_100).unwrap();
        assert_eq!(report.changes.len(), 6, "变更轨迹随报告可复核");
    }

    /// 4.03：例外审批带期限——未过期豁免、过期不豁免；撤销状态与签名验证不可豁免。
    #[test]
    fn exception_waives_binding_gaps_until_it_expires() {
        let (mut store, digest) = ready_store();
        let packs = vec![ProvenanceStore::key("rules-gjb", "2024")];

        // 登记例外：豁免未绑定制品的构建环境缺项（期限至 4_000）
        store
            .register_exception(ProvenanceException {
                exception_id: "exc-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_BUILD_ENV.into(),
                reason: "构建环境记录待补".into(),
                approved_by: "carol".into(),
                valid_until_ms: 4_000,
                at_ms: 2_000,
            })
            .unwrap();
        // 不可豁免的缺项拒绝登记
        assert!(store
            .register_exception(ProvenanceException {
                exception_id: "exc-bad".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_SIGNATURE_VERIFICATION.into(),
                reason: "想跳过验签".into(),
                approved_by: "carol".into(),
                valid_until_ms: 4_000,
                at_ms: 2_000,
            })
            .is_err(), "签名验证不可豁免");
        assert!(store
            .register_exception(ProvenanceException {
                exception_id: "exc-bad2".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_REVOCATION_STATUS.into(),
                reason: "想跳过撤销状态".into(),
                approved_by: "carol".into(),
                valid_until_ms: 4_000,
                at_ms: 2_000,
            })
            .is_err(), "撤销状态不可豁免");
        // 登记时已过期拒绝；例外 ID 幂等
        assert!(store
            .register_exception(ProvenanceException {
                exception_id: "exc-dead".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_BUILD_ENV.into(),
                reason: "x".into(),
                approved_by: "carol".into(),
                valid_until_ms: 2_000,
                at_ms: 2_000,
            })
            .is_err());
        assert!(store
            .register_exception(ProvenanceException {
                exception_id: "exc-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_BUILD_ENV.into(),
                reason: "重复".into(),
                approved_by: "carol".into(),
                valid_until_ms: 9_000,
                at_ms: 2_100,
            })
            .is_err());

        // 未过期：构建环境缺项被豁免，其余缺项仍阻断（撤销状态与签名验证不可豁免）
        let report = store.release_gate("alpha", "proj-a", "sha256:unbound", &packs, 3_000).unwrap();
        let build_env = report.gaps.iter().find(|g| g.requirement == GAP_BUILD_ENV).unwrap();
        assert_eq!(build_env.waived_by.as_ref().unwrap().exception_id, "exc-1");
        assert!(report.gaps.iter().any(|g| g.requirement == GAP_SIGNATURE_VERIFICATION && g.waived_by.is_none()));
        assert!(!report.passed, "不可豁免缺项仍阻断");

        // 过期（截止 == now，严格大于）不豁免：恢复阻断并注明过期
        let report = store.release_gate("alpha", "proj-a", "sha256:unbound", &packs, 4_000).unwrap();
        let build_env = report.gaps.iter().find(|g| g.requirement == GAP_BUILD_ENV).unwrap();
        assert!(build_env.waived_by.is_none(), "过期例外不豁免");
        assert!(build_env.detail.contains("过期"), "缺项注明例外已过期: {}", build_env.detail);
        assert!(!report.passed);

        // 签名验证/撤销缺口在已绑定制品上同样不可被例外覆盖
        let (public_a, pair_a) = keypair(&SEED_A);
        let _ = (public_a, pair_a, digest);
        let mut unverifiable = ProvenanceStore::default();
        unverifiable.register_tool(tool("acme", "builder", "2.0")).unwrap();
        unverifiable
            .register_binding(binding("bind-n", "sha256:n", "commit-n", tool("acme", "builder", "2.0"), "signer-1"))
            .unwrap();
        let report = unverifiable.release_gate("alpha", "proj-a", "sha256:n", &[], 2_000).unwrap();
        assert_eq!(
            report.gaps.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec![GAP_SIGNATURE_VERIFICATION],
            "已绑定但未验签：只缺签名验证"
        );
        assert!(!report.passed);
    }

    /// SBOM 衔接：同一制品在 SBOM 面关联到源提交、构建环境、依赖与签名；依赖不在
    /// SBOM 清单内显式失败（不重造 SBOM 体系）。
    #[test]
    fn sbom_links_binding_to_commit_environment_dependencies_and_signature() {
        let (store, digest) = ready_store();
        let b = store.bindings.get("bind-1").unwrap().clone();
        let sbom = build_sbom(
            "proj-a",
            &[AssetRecord {
                id: "libcore".into(),
                kind: AssetKind::Component,
                name: "libcore".into(),
                version: "1.2.0".into(),
                rel_path: "components/libcore".into(),
                source_line: "component".into(),
                space_id: "proj-a".into(),
                shared_verified: true,
                tags: vec![],
            }],
        )
        .unwrap();
        let link = store.sbom_link(&sbom, &b).unwrap();
        assert_eq!(link.source_commit, "commit-aaa");
        assert_eq!(link.build_env, env());
        assert_eq!(link.dependencies, vec!["libcore".to_string()]);
        assert!(link.signature_verified && !link.signer_revoked);
        assert_eq!(link.artifact_digest, digest);

        // 依赖不在 SBOM 清单内 → 显式失败
        let mut foreign = b.clone();
        foreign.dependencies = vec![dep("libghost", "1.0.0", "d")];
        let err = store.sbom_link(&sbom, &foreign).unwrap_err();
        assert!(err.contains("libghost"), "{err}");
        // SBOM 空间与绑定空间不一致 → 显式失败
        let other = build_sbom("proj-b", &[]).unwrap();
        assert!(store.sbom_link(&other, &b).is_err());
        // 撤销后衔接面如实反映撤销态
        let mut revoked = store.clone();
        revoked
            .record_signer_revocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Revoke,
                reason: "泄露".into(),
                by: "carol".into(),
                at_ms: 2_000,
            })
            .unwrap();
        let link = revoked.sbom_link(&sbom, &b).unwrap();
        assert!(link.signer_revoked && !link.signature_verified);
    }
}
