//! 10.2 蓝图：候选推荐、画布连线与 CLI 共用同一蓝图，显式锁定、拓扑验证与按锁物化
//! （分册 10 产品接入第二步）。
//!
//! 领域：
//! - **单一蓝图工件**：`BlueprintContent` 是画布、CLI 与推荐生成共用的一份内容；来源
//!   （`BlueprintProvenance`）只进历史，不进规范化摘要；`layout` 只属于画布，不进摘要。
//! - **显式锁定**：每个节点显式写入 `NodeLock`（市场版本的契约快照：构件 ID 及版本、摘要、
//!   接口、输入输出、属性、依赖与数据集授权、许可证）；`locked_by` / `locked_at_ms` 不进摘要。
//! - **拓扑验证（fail-closed）**：未锁定 / 重复构件 / 边冲突 / 缺失提供者 / 多候选未显式选定 /
//!   循环（`lock_order::order`）均阻断；节点自身的 `provides` 满足自身 `requires`，不成边。
//!   失败不改变草稿、不盖戳；成功盖 `ValidationStamp`（绑定两个摘要与顺序）。
//! - **按锁物化**：只认 `validated` 戳与当前草稿一致的蓝图；逐节点（按顺序）调
//!   `MarketStore::resolve_component`（四道市场闸门的唯一实现）；锁陈旧（摘要不符）拒绝并
//!   点名两个摘要；带授权的锁定依赖经与晋升共享的 `MarketStore::check_dependency_grant`
//!   判定；只产 `AssemblyPlan` + `DeploymentManifest` + `MaterializationRecord`——不写使用
//!   记录、不落盘组装、不写市场 / 资产目录 / 共享根。
//! - **比较**：修订间 `diff`（`rev = 0` 为当前草稿）与运行输入比较 `compare_materialization`。
//! - **候选推荐**：确定性匹配（只在显式 `required_interfaces` 上，不做自然语言解析 / AI）；
//!   经确认从新鲜提案生成普通可编辑蓝图。
//! - **回退不改输入资产**：保存 / 撤销 / 重开与任何蓝图操作都不写市场记录、资产目录或共享根。
//!
//! 边界：不做画布 UI / 拖拽前端 / 10.3 沙箱预览；不改 10.1（`market.rs` 仅抽出依赖授权共享
//! 助手）与 05–09 语义；推荐不做真实 AI。

use crate::assets::AssetCatalog;
use crate::design::Tradeoff;
use crate::dsl::{is_valid_interface, DslInterfaces};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::lines::{AssemblyPlan, DeployTarget, DeploymentManifest, LineKind};
use crate::lock_order::order as lock_order;
use crate::market::{
    version_key, ComponentCategory, ComponentVersion, DependencyRef, LicenseRef, MarketStore,
    VersionStatus, AUDIT_LABEL_MARKET_NON_EXECUTABLE, AUDIT_LABEL_MARKET_REVOKED,
    AUDIT_LABEL_MARKET_UNSUPPLEMENTED, AUDIT_LABEL_MARKET_UNVERIFIED, AUDIT_LABEL_MARKET_VERSION,
    MAX_MARKET_DIGEST_BYTES, MAX_MARKET_ID_BYTES, MAX_MARKET_SCOPE_BYTES, MAX_MARKET_TEXT_BYTES,
    MAX_MARKET_VERSION_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// 归档标签（本册）：循环被拒。
pub const AUDIT_LABEL_BLUEPRINT_CYCLE: &str = "cycle";
/// 拒绝标签：节点未锁定 / 缺失提供者 / 空蓝图。
pub const AUDIT_LABEL_BLUEPRINT_MISSING: &str = "missing";
/// 拒绝标签：多候选提供者未显式选定。
pub const AUDIT_LABEL_BLUEPRINT_AMBIGUOUS: &str = "ambiguous";
/// 拒绝标签：重复构件 / 边冲突（非提供者、不在 requires、重复边、未知端点）。
pub const AUDIT_LABEL_BLUEPRINT_CONFLICT: &str = "conflict";
/// 拒绝标签：节点尚未显式锁定。
pub const AUDIT_LABEL_BLUEPRINT_UNLOCKED: &str = "unlocked";
/// 拒绝标签：未通过拓扑验证或验证戳与当前草稿不一致。
pub const AUDIT_LABEL_BLUEPRINT_UNVALIDATED: &str = "unvalidated";
/// 拒绝标签：锁已陈旧（锁文件摘要 / 版本 / 归属与市场版本不一致）。
pub const AUDIT_LABEL_BLUEPRINT_STALE_LOCK: &str = "stale-lock";
/// 拒绝标签：提案已陈旧（候选版本不再受控或摘要变化）。
pub const AUDIT_LABEL_BLUEPRINT_STALE_PROPOSAL: &str = "stale-proposal";
/// 拒绝标签：提案 ID 不存在或与请求的组织 / 空间不符。
pub const AUDIT_LABEL_BLUEPRINT_PROPOSAL: &str = "blueprint-proposal";

/// 节点上限。
pub const MAX_BLUEPRINT_NODES: usize = 64;
/// 边上限。
pub const MAX_BLUEPRINT_EDGES: usize = 256;
/// 撤销栈上限（满则丢最旧一条并写事件）。
pub const MAX_BLUEPRINT_UNDO: usize = 32;
/// 意图文本字节上限。
pub const MAX_BLUEPRINT_INTENT_BYTES: usize = 4096;
/// 提案必需接口上限。
pub const MAX_BLUEPRINT_REQUIRED_INTERFACES: usize = 32;
/// 画布位置文本字节上限（opaque，不进摘要）。
pub const MAX_BLUEPRINT_LAYOUT_BYTES: usize = 256;
/// 提案排序规则原文（`rule` 字段）。
pub const RECOMMEND_RULE: &str = "排序规则：覆盖必需接口数降序 → 缺少接口数升序 → 需跨空间授权者靠后 → 构件 ID 字典序升序；同构件多版本取最近登记（同刻取版本串字典序最大）的受控可执行版本；替代给出未选原因；意图文本原样记录，匹配只在显式必需接口上进行，不做自然语言解析";

/// 蓝图来源：CLI / 画布 / 推荐确认。只进历史与来源，不进规范化摘要。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum BlueprintSource {
    #[default]
    Cli,
    Canvas,
    Recommendation,
}

impl BlueprintSource {
    pub fn as_label(self) -> &'static str {
        match self {
            BlueprintSource::Cli => "cli",
            BlueprintSource::Canvas => "canvas",
            BlueprintSource::Recommendation => "recommendation",
        }
    }
}

/// 蓝图来源（只进历史与来源，不进规范化摘要）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlueprintProvenance {
    pub source: BlueprintSource,
    /// 业务意图原样记录
    #[serde(default)]
    pub intent: String,
    /// 经确认生成时引用的提案 ID（否则为空）
    #[serde(default)]
    pub proposal_id: String,
}

/// 锁定的依赖（契约快照）：类别 + 构件 ID + 版本 + 摘要 + 数据集授权 ID。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LockedDependency {
    pub category: ComponentCategory,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    /// 类型同 `DependencyRef::grant_id`
    #[serde(default)]
    pub grant_id: Option<String>,
}

/// 显式锁：市场版本的契约快照（`locked_by` / `locked_at_ms` 不参与摘要）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeLock {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub organization: String,
    /// 属主空间
    pub owner_space_id: String,
    pub category: ComponentCategory,
    #[serde(default)]
    pub interfaces: DslInterfaces,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub properties: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<LockedDependency>,
    pub license: LicenseRef,
    pub locked_by: String,
    pub locked_at_ms: u64,
}

/// 蓝图节点：节点 ID + 构件 ID + 版本 + 画布位置（不进摘要）+ 显式锁。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlueprintNode {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    #[serde(default)]
    pub layout: String,
    #[serde(default)]
    pub lock: Option<NodeLock>,
}

/// 显式连线：`from` 的 `requires` 里的 `interface` 由 `to` 的 `provides` 满足。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct BlueprintEdge {
    pub from_node_id: String,
    pub to_node_id: String,
    pub interface: String,
}

/// 蓝图内容（画布、CLI 与推荐生成共用）：每次变更后 nodes 按 `node_id` 升序、edges 按
/// `(from_node_id, to_node_id, interface)` 升序。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlueprintContent {
    pub app_id: String,
    pub line: LineKind,
    pub target: DeployTarget,
    #[serde(default)]
    pub nodes: Vec<BlueprintNode>,
    #[serde(default)]
    pub edges: Vec<BlueprintEdge>,
}

/// 蓝图修订（append-only）：保存时的内容、两个摘要与当时是否已验证。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlueprintRevision {
    pub rev: u64,
    pub content: BlueprintContent,
    pub normalized_digest: String,
    pub lock_digest: String,
    pub validated: bool,
    pub saved_by: String,
    pub at_ms: u64,
}

/// 验证戳：绑定当时的规范化摘要、锁摘要与节点顺序。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ValidationStamp {
    pub normalized_digest: String,
    pub lock_digest: String,
    pub order: Vec<String>,
    pub by: String,
    pub at_ms: u64,
}

/// 物化节点（锁定后的版本与摘要；可执行构件的跨空间授权为判定选中的那条）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MaterializedNode {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    #[serde(default)]
    pub grant_id: Option<String>,
}

/// 物化记录（append-only；这就是「运行输入」）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MaterializationRecord {
    pub blueprint_id: String,
    pub rev: u64,
    pub normalized_digest: String,
    pub lock_digest: String,
    pub order: Vec<String>,
    pub nodes: Vec<MaterializedNode>,
    pub plan: AssemblyPlan,
    pub manifest: DeploymentManifest,
    pub by: String,
    pub at_ms: u64,
}

/// 蓝图历史事件（追加留存）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlueprintEvent {
    pub action: String,
    pub source: BlueprintSource,
    pub by: String,
    pub at_ms: u64,
    pub detail: String,
}

/// 蓝图工件。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Blueprint {
    pub blueprint_id: String,
    pub organization: String,
    pub space_id: String,
    pub provenance: BlueprintProvenance,
    pub draft: BlueprintContent,
    #[serde(default)]
    pub undo_stack: Vec<BlueprintContent>,
    #[serde(default)]
    pub revisions: Vec<BlueprintRevision>,
    #[serde(default)]
    pub validated: Option<ValidationStamp>,
    #[serde(default)]
    pub materializations: Vec<MaterializationRecord>,
    #[serde(default)]
    pub history: Vec<BlueprintEvent>,
    pub created_by: String,
    pub at_ms: u64,
}

/// `requires` 解算方式：唯一匹配（隐式边）或少候选后显式选定。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionHow {
    Unique,
    Explicit,
}

/// 一条已解算的接口依赖（「解释推荐理由」在验证侧的落点）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementResolution {
    pub node_id: String,
    pub interface: String,
    pub provider_node_id: String,
    pub how: ResolutionHow,
}

/// 拓扑验证报告。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ValidationReport {
    pub ok: bool,
    pub unlocked: Vec<String>,
    pub conflicts: Vec<String>,
    pub missing: Vec<String>,
    pub ambiguous: Vec<String>,
    pub cycle: bool,
    pub order: Vec<String>,
    pub resolutions: Vec<RequirementResolution>,
    pub normalized_digest: String,
    pub lock_digest: String,
}

impl ValidationReport {
    /// 失败报告的审计标签前缀（`cycle` / `conflict` / `missing` / `ambiguous` / `unlocked`）；
    /// 成功报告为 `validated`。
    pub fn label(&self) -> &'static str {
        if self.ok {
            return "validated";
        }
        if self.cycle {
            return AUDIT_LABEL_BLUEPRINT_CYCLE;
        }
        if !self.conflicts.is_empty() {
            return AUDIT_LABEL_BLUEPRINT_CONFLICT;
        }
        if !self.missing.is_empty() {
            return AUDIT_LABEL_BLUEPRINT_MISSING;
        }
        if !self.ambiguous.is_empty() {
            return AUDIT_LABEL_BLUEPRINT_AMBIGUOUS;
        }
        if !self.unlocked.is_empty() {
            return AUDIT_LABEL_BLUEPRINT_UNLOCKED;
        }
        AUDIT_LABEL_BLUEPRINT_CONFLICT
    }
}

/// 推荐候选的一个节点版本。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecommendedCandidate {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub category: ComponentCategory,
    pub owner_space_id: String,
    pub covered: Vec<String>,
    pub missing: Vec<String>,
    pub needs_grant: bool,
    #[serde(default)]
    pub dependencies: Vec<DependencyRef>,
    #[serde(default)]
    pub alternatives: Vec<RecommendationAlternative>,
    #[serde(default)]
    pub tradeoffs: Vec<Tradeoff>,
}

/// 提供同类接口但未被选中的版本及未选原因。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecommendationAlternative {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub reason: String,
}

/// 候选推荐提案（确定性内容；`proposal_id` = 内容 SHA-256 前缀 `prop-`）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RecommendationProposal {
    pub proposal_id: String,
    pub organization: String,
    pub space_id: String,
    pub intent: String,
    pub required_interfaces: Vec<String>,
    pub candidates: Vec<RecommendedCandidate>,
    pub uncovered: Vec<String>,
    pub rule: String,
    pub by: String,
    pub at_ms: u64,
}

/// 修订间差异里的节点摘要。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeSummary {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
}

/// 变更节点（from → to）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeChange {
    pub node_id: String,
    pub from: NodeSummary,
    pub to: NodeSummary,
}

/// 两个修订的比较结果。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlueprintDiff {
    pub from_rev: u64,
    pub to_rev: u64,
    pub from_normalized_digest: String,
    pub to_normalized_digest: String,
    pub from_lock_digest: String,
    pub to_lock_digest: String,
    pub normalized_identical: bool,
    pub lock_identical: bool,
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub changed_nodes: Vec<NodeChange>,
    pub added_edges: Vec<BlueprintEdge>,
    pub removed_edges: Vec<BlueprintEdge>,
}

/// 运行输入比较中的一个节点：期望（物化记录）与当前（草稿 / 指定修订）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeInput {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
}

/// 逐节点比较项。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeComparison {
    pub node_id: String,
    pub expected: NodeInput,
    pub actual: Option<NodeInput>,
    pub matches: bool,
}

/// 比较某条物化记录与当前蓝图（或指定修订）的运行输入。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MaterializationComparison {
    pub index: usize,
    pub record_rev: u64,
    pub blueprint_digest_match: bool,
    pub lock_digest_match: bool,
    pub order_match: bool,
    pub expected_order: Vec<String>,
    pub actual_order: Vec<String>,
    pub nodes: Vec<NodeComparison>,
    /// 当前草稿里不在该物化记录中的节点
    pub extra_nodes: Vec<String>,
    pub identical: bool,
}

/// 蓝图 WAL 内层枚举：镜像 store 方法；重放与写路径共用 `BlueprintStore::apply_op`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum BlueprintWalOp {
    Create {
        organization: String,
        space_id: String,
        app_id: String,
        line: LineKind,
        target: DeployTarget,
        source: BlueprintSource,
    },
    NodeAdd {
        node: BlueprintNode,
        source: BlueprintSource,
    },
    NodeMove {
        node_id: String,
        layout: String,
        source: BlueprintSource,
    },
    NodeRemove {
        node_id: String,
        source: BlueprintSource,
    },
    EdgeConnect {
        edge: BlueprintEdge,
        source: BlueprintSource,
    },
    EdgeRemove {
        edge: BlueprintEdge,
        source: BlueprintSource,
    },
    Lock {
        node_id: String,
        lock: NodeLock,
        source: BlueprintSource,
    },
    Save,
    Undo,
    Reopen {
        rev: u64,
    },
    Validated {
        stamp: ValidationStamp,
    },
    Materialize {
        record: MaterializationRecord,
    },
    ProposalSave {
        proposal: RecommendationProposal,
    },
    FromProposal {
        organization: String,
        space_id: String,
        proposal_id: String,
        app_id: String,
        line: LineKind,
        target: DeployTarget,
    },
}

/// 蓝图台账。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlueprintStore {
    pub blueprints: BTreeMap<String, Blueprint>,
    pub proposals: BTreeMap<String, RecommendationProposal>,
}

// —— 确定性摘要 ——

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Serialize)]
struct CanonicalDependency<'a> {
    category: ComponentCategory,
    component_id: &'a str,
    version: &'a str,
    artifact_digest: &'a str,
    grant_id: Option<&'a str>,
}

#[derive(Serialize)]
struct CanonicalLicense<'a> {
    license_id: &'a str,
    text_ref: &'a str,
}

#[derive(Serialize)]
struct CanonicalLock<'a> {
    component_id: &'a str,
    version: &'a str,
    artifact_digest: &'a str,
    organization: &'a str,
    owner_space_id: &'a str,
    category: ComponentCategory,
    interfaces: &'a DslInterfaces,
    inputs: &'a [String],
    outputs: &'a [String],
    properties: &'a [String],
    dependencies: Vec<CanonicalDependency<'a>>,
    license: CanonicalLicense<'a>,
}

#[derive(Serialize)]
struct CanonicalNode<'a> {
    node_id: &'a str,
    component_id: &'a str,
    version: &'a str,
    lock: Option<CanonicalLock<'a>>,
}

#[derive(Serialize)]
struct CanonicalEdge<'a> {
    from_node_id: &'a str,
    to_node_id: &'a str,
    interface: &'a str,
}

#[derive(Serialize)]
struct CanonicalBlueprint<'a> {
    app_id: &'a str,
    space_id: &'a str,
    line: LineKind,
    target: DeployTarget,
    nodes: Vec<CanonicalNode<'a>>,
    edges: Vec<CanonicalEdge<'a>>,
}

#[derive(Serialize)]
struct CanonicalLockEntry<'a> {
    node_id: &'a str,
    lock: Option<CanonicalLock<'a>>,
}

fn canonical_lock(lock: &NodeLock) -> CanonicalLock<'_> {
    CanonicalLock {
        component_id: &lock.component_id,
        version: &lock.version,
        artifact_digest: &lock.artifact_digest,
        organization: &lock.organization,
        owner_space_id: &lock.owner_space_id,
        category: lock.category,
        interfaces: &lock.interfaces,
        inputs: &lock.inputs,
        outputs: &lock.outputs,
        properties: &lock.properties,
        dependencies: lock
            .dependencies
            .iter()
            .map(|d| CanonicalDependency {
                category: d.category,
                component_id: &d.component_id,
                version: &d.version,
                artifact_digest: &d.artifact_digest,
                grant_id: d.grant_id.as_deref(),
            })
            .collect(),
        license: CanonicalLicense {
            license_id: &lock.license.license_id,
            text_ref: &lock.license.text_ref,
        },
    }
}

fn sorted_nodes(content: &BlueprintContent) -> Vec<&BlueprintNode> {
    let mut nodes: Vec<&BlueprintNode> = content.nodes.iter().collect();
    nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    nodes
}

fn edge_key(edge: &BlueprintEdge) -> (&str, &str, &str) {
    (edge.from_node_id.as_str(), edge.to_node_id.as_str(), edge.interface.as_str())
}

fn sorted_edges(mut edges: Vec<BlueprintEdge>) -> Vec<BlueprintEdge> {
    edges.sort_by(|a, b| edge_key(a).cmp(&edge_key(b)));
    edges.dedup();
    edges
}

/// 规范化蓝图摘要：`{app_id, space_id, line, target, nodes(按 node_id 升序，锁去
/// locked_by/locked_at_ms，不含 layout), edges(已解析边，按 (from,to,interface) 升序)}`。
fn normalized_digest_of(space_id: &str, content: &BlueprintContent, resolved: &[BlueprintEdge]) -> String {
    let nodes = sorted_nodes(content)
        .into_iter()
        .map(|n| CanonicalNode {
            node_id: &n.node_id,
            component_id: &n.component_id,
            version: &n.version,
            lock: n.lock.as_ref().map(canonical_lock),
        })
        .collect();
    let resolved_edges = sorted_edges(resolved.to_vec());
    let edges: Vec<CanonicalEdge<'_>> = resolved_edges
        .iter()
        .map(|e| CanonicalEdge {
            from_node_id: &e.from_node_id,
            to_node_id: &e.to_node_id,
            interface: &e.interface,
        })
        .collect();
    let canonical = CanonicalBlueprint {
        app_id: &content.app_id,
        space_id,
        line: content.line,
        target: content.target,
        nodes,
        edges,
    };
    let json = serde_json::to_string(&canonical).expect("规范化蓝图序列化不可失败");
    sha256_hex(json.as_bytes())
}

/// 锁文件摘要：按 node_id 升序的 `[{node_id, lock(去 locked_by/locked_at_ms)}]`。
fn lock_digest_of(content: &BlueprintContent) -> String {
    let entries: Vec<CanonicalLockEntry<'_>> = sorted_nodes(content)
        .into_iter()
        .map(|n| CanonicalLockEntry {
            node_id: &n.node_id,
            lock: n.lock.as_ref().map(canonical_lock),
        })
        .collect();
    let json = serde_json::to_string(&entries).expect("锁文件序列化不可失败");
    sha256_hex(json.as_bytes())
}

/// 由报告里的解算结果还原已解析边（隐式唯一匹配 + 显式选定）。
pub fn resolved_edges_of(report: &ValidationReport) -> Vec<BlueprintEdge> {
    sorted_edges(
        report
            .resolutions
            .iter()
            .map(|r| BlueprintEdge {
                from_node_id: r.node_id.clone(),
                to_node_id: r.provider_node_id.clone(),
                interface: r.interface.clone(),
            })
            .collect(),
    )
}

// —— 结构校验 ——

fn check_layout(layout: &str) -> Result<(), String> {
    if layout.len() > MAX_BLUEPRINT_LAYOUT_BYTES {
        return Err(format!("画布位置超过 {MAX_BLUEPRINT_LAYOUT_BYTES} 字节上限"));
    }
    if layout.chars().any(|c| c.is_control()) {
        return Err("画布位置不得含控制字符".into());
    }
    Ok(())
}

fn check_node(node: &BlueprintNode) -> Result<(), String> {
    let who = format!("蓝图节点 {}", node.node_id);
    if !is_safe_id(&node.node_id, MAX_MARKET_SCOPE_BYTES) {
        return Err(format!(
            "{who}: 节点 ID 非法（须为小写字母数字与 . _ -，≤{MAX_MARKET_SCOPE_BYTES} 字节）"
        ));
    }
    if !is_safe_id(&node.component_id, MAX_MARKET_ID_BYTES) {
        return Err(format!("{who}: 构件 ID 非法: {:?}", node.component_id));
    }
    if !is_safe_version(&node.version, MAX_MARKET_VERSION_BYTES) {
        return Err(format!("{who}: 构件版本非法: {:?}", node.version));
    }
    check_layout(&node.layout).map_err(|e| format!("{who}: {e}"))?;
    Ok(())
}

fn check_locked_dependency(dep: &LockedDependency, who: &str) -> Result<(), String> {
    if !is_safe_id(&dep.component_id, MAX_MARKET_ID_BYTES) {
        return Err(format!("{who}: 锁定依赖的构件 ID 非法: {:?}", dep.component_id));
    }
    if !is_safe_version(&dep.version, MAX_MARKET_VERSION_BYTES) {
        return Err(format!("{who}: 锁定依赖的版本非法: {:?}", dep.version));
    }
    if dep.artifact_digest.trim().is_empty() || dep.artifact_digest.len() > MAX_MARKET_DIGEST_BYTES {
        return Err(format!(
            "{who}: 锁定依赖 {}@{} 的制品摘要不能为空且不得超过 {MAX_MARKET_DIGEST_BYTES} 字节",
            dep.component_id, dep.version
        ));
    }
    match (&dep.grant_id, dep.category) {
        (None, ComponentCategory::Dataset) => Err(format!(
            "{who}: 锁定依赖 {}@{} 类别为数据集，须带授权 ID",
            dep.component_id, dep.version
        )),
        (Some(grant_id), _) => {
            if is_safe_id(grant_id, MAX_MARKET_SCOPE_BYTES) {
                Ok(())
            } else {
                Err(format!("{who}: 锁定依赖的授权 ID 非法: {grant_id:?}"))
            }
        }
        (None, _) => Ok(()),
    }
}

fn validate_lock(lock: &NodeLock, node: &BlueprintNode) -> Result<(), String> {
    let who = format!("蓝图节点 {}", node.node_id);
    if lock.component_id != node.component_id || lock.version != node.version {
        return Err(format!(
            "{who}: 锁声明的构件 {}@{} 与节点声明 {}@{} 不一致——锁须是节点所引用版本的快照",
            lock.component_id, lock.version, node.component_id, node.version
        ));
    }
    if lock.artifact_digest.trim().is_empty() || lock.artifact_digest.len() > MAX_MARKET_DIGEST_BYTES {
        return Err(format!(
            "{who}: 锁的制品摘要不能为空且不得超过 {MAX_MARKET_DIGEST_BYTES} 字节"
        ));
    }
    if !is_safe_id(&lock.organization, MAX_MARKET_SCOPE_BYTES) {
        return Err(format!("{who}: 锁的所属组织非法: {:?}", lock.organization));
    }
    if !is_safe_id(&lock.owner_space_id, MAX_MARKET_SCOPE_BYTES) {
        return Err(format!("{who}: 锁的属主空间非法: {:?}", lock.owner_space_id));
    }
    if !lock.category.executable() {
        return Err(format!(
            "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: {who} 锁定的构件 {} 类别为{}，不得作为可执行构件进入蓝图",
            lock.component_id,
            lock.category.name()
        ));
    }
    for iface in lock.interfaces.provides.iter().chain(&lock.interfaces.requires) {
        if !is_valid_interface(iface) {
            return Err(format!("{who}: 锁的接口标识非法(应为 name@major): {iface:?}"));
        }
    }
    for iface in lock.inputs.iter().chain(&lock.outputs) {
        if !is_valid_interface(iface) {
            return Err(format!("{who}: 锁的输入输出接口非法(应为 name@major): {iface:?}"));
        }
    }
    for property in &lock.properties {
        if !is_safe_rel_path(property, 6) {
            return Err(format!("{who}: 锁的属性引用相对路径非法: {property:?}"));
        }
    }
    for dep in &lock.dependencies {
        check_locked_dependency(dep, &who)?;
    }
    lock.license.validate().map_err(|e| format!("{who}: {e}"))?;
    if lock.locked_by.trim().is_empty() || lock.locked_by.len() > MAX_MARKET_TEXT_BYTES {
        return Err(format!(
            "{who}: 锁定人不能为空且不得超过 {MAX_MARKET_TEXT_BYTES} 字节"
        ));
    }
    Ok(())
}

/// 从市场版本建立显式锁：须存在、未撤回、受控（已验证）、类别可执行、已补录许可证。
pub fn lock_from_market(
    market: &MarketStore,
    component_id: &str,
    version: &str,
    by: &str,
    at_ms: u64,
) -> Result<NodeLock, String> {
    let key = version_key(component_id, version);
    let Some(record) = market.versions.get(&key) else {
        return Err(format!("{AUDIT_LABEL_MARKET_VERSION}: 构件版本不存在: {key}"));
    };
    if record.status == VersionStatus::Revoked {
        return Err(format!(
            "{AUDIT_LABEL_MARKET_REVOKED}: 构件 {key} 已撤回，不得锁定为蓝图节点"
        ));
    }
    if record.status != VersionStatus::Controlled {
        return Err(format!(
            "{AUDIT_LABEL_MARKET_UNVERIFIED}: 构件 {key} 尚未受控（未验证），蓝图只锁定受控（已验证）版本"
        ));
    }
    if !record.category.executable() {
        return Err(format!(
            "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 构件 {key} 类别为{}，不得作为可执行构件锁定为蓝图节点",
            record.category.name()
        ));
    }
    let Some(license) = record.license.clone() else {
        return Err(format!(
            "{AUDIT_LABEL_MARKET_UNSUPPLEMENTED}: 构件 {key} 缺许可证，无法建立锁"
        ));
    };
    let mut dependencies = Vec::with_capacity(record.dependencies.len());
    for dep in &record.dependencies {
        let dep_key = version_key(&dep.component_id, &dep.version);
        let Some(dep_version) = market.versions.get(&dep_key) else {
            return Err(format!(
                "{AUDIT_LABEL_MARKET_VERSION}: 构件 {key} 的依赖 {dep_key} 未登记，无法建立锁"
            ));
        };
        dependencies.push(LockedDependency {
            category: dep.category,
            component_id: dep.component_id.clone(),
            version: dep.version.clone(),
            artifact_digest: dep_version.artifact_digest.clone(),
            grant_id: dep.grant_id.clone(),
        });
    }
    Ok(NodeLock {
        component_id: record.component_id.clone(),
        version: record.version.clone(),
        artifact_digest: record.artifact_digest.clone(),
        organization: record.organization.clone(),
        owner_space_id: record.space_id.clone(),
        category: record.category,
        interfaces: record.interfaces.clone(),
        inputs: record.inputs.clone(),
        outputs: record.outputs.clone(),
        properties: record.properties.clone(),
        dependencies,
        license,
        locked_by: by.to_string(),
        locked_at_ms: at_ms,
    })
}

// —— 拓扑验证（纯计算） ——

/// 拓扑验证（纯计算，不改任何状态）：
/// 1. 每个节点都必须已锁定；2. 同一 `component_id` 不得出现在多个节点；3. 边两端须存在、
/// 接口须在 `from.requires` 与 `to.provides` 里、不重复；4. 逐节点逐 `requires` 解算（自身
/// `provides` 自足；缺失 / 唯一 / 多候选未显式选定）；5. 节点键 = `component_id@version`，已解析边
/// （显式边 + 解算边）交给 `lock_order::order`（循环 → `cycle`）。
/// 失败时调用方不得盖戳、不得改草稿。
pub fn validate_content(space_id: &str, content: &BlueprintContent) -> ValidationReport {
    let nodes = sorted_nodes(content);
    let mut unlocked = Vec::new();
    let mut conflicts = Vec::new();
    let mut missing = Vec::new();
    let mut ambiguous = Vec::new();
    let mut resolutions: Vec<RequirementResolution> = Vec::new();

    if nodes.is_empty() {
        missing.push("蓝图没有任何节点——至少需要一个已锁定节点".into());
    }
    if nodes.len() > MAX_BLUEPRINT_NODES {
        conflicts.push(format!("蓝图节点数 {} 超过上限 {MAX_BLUEPRINT_NODES}", nodes.len()));
    }
    if content.edges.len() > MAX_BLUEPRINT_EDGES {
        conflicts.push(format!("蓝图边数 {} 超过上限 {MAX_BLUEPRINT_EDGES}", content.edges.len()));
    }

    // 步骤 1：每个节点都必须已锁定；锁与节点声明一致。
    let mut node_by_id: BTreeMap<&str, &BlueprintNode> = BTreeMap::new();
    for node in &nodes {
        if node_by_id.insert(node.node_id.as_str(), node).is_some() {
            conflicts.push(format!("蓝图节点 ID 重复: {}", node.node_id));
        }
        match &node.lock {
            None => unlocked.push(node.node_id.clone()),
            Some(lock) => {
                if lock.component_id != node.component_id || lock.version != node.version {
                    conflicts.push(format!(
                        "节点 {} 的锁（{}@{}）与节点声明（{}@{}）不一致",
                        node.node_id, lock.component_id, lock.version, node.component_id, node.version
                    ));
                }
                if !lock.category.executable() {
                    conflicts.push(format!(
                        "{AUDIT_LABEL_MARKET_NON_EXECUTABLE}: 节点 {} 锁定的构件 {} 类别为{}，不得作为可执行构件进入蓝图",
                        node.node_id,
                        lock.component_id,
                        lock.category.name()
                    ));
                }
            }
        }
    }

    // 步骤 2：同一 component_id 出现在多个节点。
    let mut by_component: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in &nodes {
        by_component
            .entry(node.component_id.as_str())
            .or_default()
            .push(node.node_id.as_str());
    }
    for (component_id, node_ids) in &by_component {
        if node_ids.len() > 1 {
            conflicts.push(format!(
                "构件 {component_id} 被多个节点引用: {}",
                node_ids.join("、")
            ));
        }
    }

    // 步骤 3：边（两端存在、接口在 from.requires 与 to.provides、不重复）。
    let mut seen_edges: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    let mut explicit_edges: Vec<BlueprintEdge> = Vec::new();
    for edge in &content.edges {
        if !seen_edges.insert(edge_key(edge)) {
            conflicts.push(format!(
                "重复边: {} -> {} ({})",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
            continue;
        }
        let from = node_by_id.get(edge.from_node_id.as_str());
        let to = node_by_id.get(edge.to_node_id.as_str());
        let (Some(from), Some(to)) = (from, to) else {
            conflicts.push(format!(
                "边 {} -> {} ({}) 的端点节点不存在",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
            continue;
        };
        let (Some(from_lock), Some(to_lock)) = (&from.lock, &to.lock) else {
            conflicts.push(format!(
                "边 {} -> {} ({}) 触及未锁定节点，不得作为显式选定",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
            continue;
        };
        let mut ok = true;
        if !from_lock.interfaces.requires.iter().any(|r| r == &edge.interface) {
            conflicts.push(format!(
                "边 {} -> {} 的接口 {} 不在节点 {} 的 requires 里",
                edge.from_node_id, edge.to_node_id, edge.interface, edge.from_node_id
            ));
            ok = false;
        }
        if !to_lock.interfaces.provides.iter().any(|p| p == &edge.interface) {
            conflicts.push(format!(
                "边 {} -> {} 的接口 {} 不在节点 {} 的 provides 里（{} 不是该接口的提供者）",
                edge.from_node_id, edge.to_node_id, edge.interface, edge.to_node_id, edge.to_node_id
            ));
            ok = false;
        }
        if ok {
            explicit_edges.push(edge.clone());
        }
    }

    // 步骤 4：逐节点逐 requires 解算。
    for node in &nodes {
        let Some(lock) = &node.lock else {
            continue;
        };
        let mut requires: Vec<&String> = lock.interfaces.requires.iter().collect();
        requires.sort();
        requires.dedup();
        for interface in requires {
            // 节点自身的 provides 满足自身 requires，不成边。
            if lock.interfaces.provides.iter().any(|p| p == interface) {
                continue;
            }
            let explicit_targets: Vec<&str> = explicit_edges
                .iter()
                .filter(|e| e.from_node_id == node.node_id && &e.interface == interface)
                .map(|e| e.to_node_id.as_str())
                .collect();
            if explicit_targets.len() > 1 {
                conflicts.push(format!(
                    "节点 {} 的接口 {} 有多个显式选定: {}（同一接口只能显式选定一个提供者）",
                    node.node_id,
                    interface,
                    explicit_targets.join("、")
                ));
            }
            if let Some(target) = explicit_targets.first() {
                resolutions.push(RequirementResolution {
                    node_id: node.node_id.clone(),
                    interface: interface.clone(),
                    provider_node_id: (*target).to_string(),
                    how: ResolutionHow::Explicit,
                });
                continue;
            }
            let candidates: Vec<&str> = nodes
                .iter()
                .filter(|m| {
                    m.node_id != node.node_id
                        && m.lock.as_ref().map_or(false, |l| {
                            l.interfaces.provides.iter().any(|p| p == interface)
                        })
                })
                .map(|m| m.node_id.as_str())
                .collect();
            match candidates.len() {
                0 => missing.push(format!(
                    "节点 {} 需要的接口 {interface} 无提供者——缺失提供者",
                    node.node_id
                )),
                1 => resolutions.push(RequirementResolution {
                    node_id: node.node_id.clone(),
                    interface: interface.clone(),
                    provider_node_id: candidates[0].to_string(),
                    how: ResolutionHow::Unique,
                }),
                _ => ambiguous.push(format!(
                    "节点 {} 需要的接口 {interface} 有多个候选提供者: {}——须显式选定",
                    node.node_id,
                    candidates.join("、")
                )),
            }
        }
    }
    resolutions.sort_by(|a, b| {
        (a.node_id.as_str(), a.interface.as_str()).cmp(&(b.node_id.as_str(), b.interface.as_str()))
    });

    // 步骤 5：节点键 = component_id@version；已解析边（显式边 + 解算边）交给 lock_order::order。
    let mut order: Vec<String> = Vec::new();
    let mut cycle = false;
    if !nodes.is_empty()
        && unlocked.is_empty()
        && conflicts.is_empty()
        && missing.is_empty()
        && ambiguous.is_empty()
    {
        let key_of = |node_id: &str| -> Option<String> {
            node_by_id
                .get(node_id)
                .map(|n| format!("{}@{}", n.component_id, n.version))
        };
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut dangling = false;
        for res in &resolutions {
            match (key_of(&res.node_id), key_of(&res.provider_node_id)) {
                (Some(from), Some(to)) => pairs.push((from, to)),
                _ => dangling = true,
            }
        }
        for edge in &explicit_edges {
            match (key_of(&edge.from_node_id), key_of(&edge.to_node_id)) {
                (Some(from), Some(to)) => pairs.push((from, to)),
                _ => dangling = true,
            }
        }
        if dangling {
            conflicts.push("已解析边引用了不存在的节点键，无法确定顺序".into());
        } else {
            let node_keys: Vec<String> = nodes
                .iter()
                .map(|n| format!("{}@{}", n.component_id, n.version))
                .collect();
            let key_refs: Vec<&str> = node_keys.iter().map(String::as_str).collect();
            let pair_refs: Vec<(&str, &str)> = pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
            match lock_order(&key_refs, &pair_refs) {
                Ok(sorted) => order = sorted,
                Err("cycle") => cycle = true,
                Err(other) => conflicts.push(format!("节点顺序无法确定（lock_order: {other}）")),
            }
        }
    }

    let ok = !cycle
        && unlocked.is_empty()
        && conflicts.is_empty()
        && missing.is_empty()
        && ambiguous.is_empty();

    let mut resolved: Vec<BlueprintEdge> = explicit_edges.clone();
    resolved.extend(resolutions.iter().map(|r| BlueprintEdge {
        from_node_id: r.node_id.clone(),
        to_node_id: r.provider_node_id.clone(),
        interface: r.interface.clone(),
    }));
    let resolved = sorted_edges(resolved);
    let normalized_digest = normalized_digest_of(space_id, content, &resolved);
    let lock_digest = lock_digest_of(content);
    ValidationReport {
        ok,
        unlocked,
        conflicts,
        missing,
        ambiguous,
        cycle,
        order,
        resolutions,
        normalized_digest,
        lock_digest,
    }
}

fn summarize_node(node: &BlueprintNode) -> NodeSummary {
    NodeSummary {
        node_id: node.node_id.clone(),
        component_id: node.component_id.clone(),
        version: node.version.clone(),
        artifact_digest: node
            .lock
            .as_ref()
            .map(|l| l.artifact_digest.clone())
            .unwrap_or_default(),
    }
}

fn node_input(node: &BlueprintNode) -> Option<NodeInput> {
    let lock = node.lock.as_ref()?;
    Some(NodeInput {
        node_id: node.node_id.clone(),
        component_id: node.component_id.clone(),
        version: node.version.clone(),
        artifact_digest: lock.artifact_digest.clone(),
    })
}

impl Blueprint {
    pub fn normalized_digest(&self) -> String {
        validate_content(&self.space_id, &self.draft).normalized_digest
    }

    pub fn lock_digest(&self) -> String {
        lock_digest_of(&self.draft)
    }
}

// —— 推荐：确定性匹配 + 提案 ID ——

#[derive(Serialize)]
struct CanonicalProposalCandidate<'a> {
    component_id: &'a str,
    version: &'a str,
    artifact_digest: &'a str,
    covered: &'a [String],
    missing: &'a [String],
    needs_grant: bool,
}

#[derive(Serialize)]
struct CanonicalProposal<'a> {
    organization: &'a str,
    space_id: &'a str,
    intent: &'a str,
    required_interfaces: &'a [String],
    candidates: Vec<CanonicalProposalCandidate<'a>>,
    uncovered: &'a [String],
    rule: &'a str,
}

fn derive_proposal_id(proposal: &RecommendationProposal) -> String {
    let canonical = CanonicalProposal {
        organization: &proposal.organization,
        space_id: &proposal.space_id,
        intent: &proposal.intent,
        required_interfaces: &proposal.required_interfaces,
        candidates: proposal
            .candidates
            .iter()
            .map(|c| CanonicalProposalCandidate {
                component_id: &c.component_id,
                version: &c.version,
                artifact_digest: &c.artifact_digest,
                covered: &c.covered,
                missing: &c.missing,
                needs_grant: c.needs_grant,
            })
            .collect(),
        uncovered: &proposal.uncovered,
        rule: &proposal.rule,
    };
    let json = serde_json::to_string(&canonical).expect("提案序列化不可失败");
    format!("prop-{}", &sha256_hex(json.as_bytes())[..32])
}

fn record_event(
    bp: &mut Blueprint,
    action: &str,
    source: BlueprintSource,
    by: &str,
    at_ms: u64,
    detail: String,
) {
    bp.history.push(BlueprintEvent {
        action: action.into(),
        source,
        by: by.into(),
        at_ms,
        detail,
    });
}

/// 每次内容变更：变更前草稿压入撤销栈（满则丢最旧一条并写 `undo-dropped` 事件），清验证戳。
fn push_undo(bp: &mut Blueprint, source: BlueprintSource, by: &str, at_ms: u64) {
    let previous = bp.draft.clone();
    bp.undo_stack.push(previous);
    if bp.undo_stack.len() > MAX_BLUEPRINT_UNDO {
        let dropped = bp.undo_stack.remove(0);
        record_event(
            bp,
            "undo-dropped",
            source,
            by,
            at_ms,
            format!(
                "撤销栈超过 {MAX_BLUEPRINT_UNDO} 条，丢弃最旧一条（{} 个节点）",
                dropped.nodes.len()
            ),
        );
    }
    bp.validated = None;
}

impl BlueprintStore {
    pub fn blueprint(&self, blueprint_id: &str) -> Result<&Blueprint, String> {
        self.blueprints
            .get(blueprint_id)
            .ok_or_else(|| format!("蓝图不存在: {blueprint_id}"))
    }

    fn blueprint_mut(&mut self, blueprint_id: &str) -> Result<&mut Blueprint, String> {
        self.blueprints
            .get_mut(blueprint_id)
            .ok_or_else(|| format!("蓝图不存在: {blueprint_id}"))
    }

    // —— 编辑操作 ——

    /// 新建蓝图：内容为空、无锁、无修订；来源只作 provenance 与首条历史。
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        blueprint_id: &str,
        organization: &str,
        space_id: &str,
        app_id: &str,
        line: LineKind,
        target: DeployTarget,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        if !is_safe_id(blueprint_id, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!(
                "蓝图 ID 非法（须为小写字母数字与 . _ -，≤{MAX_MARKET_SCOPE_BYTES} 字节）: {blueprint_id:?}"
            ));
        }
        if !is_safe_id(organization, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!("蓝图所属组织非法: {organization:?}"));
        }
        if !is_safe_id(space_id, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!("蓝图所属空间非法: {space_id:?}"));
        }
        if !is_safe_id(app_id, MAX_MARKET_ID_BYTES) {
            return Err(format!("蓝图应用 ID 非法: {app_id:?}"));
        }
        if by.trim().is_empty() || by.len() > MAX_MARKET_TEXT_BYTES {
            return Err(format!("蓝图创建人不能为空且不得超过 {MAX_MARKET_TEXT_BYTES} 字节"));
        }
        if self.blueprints.contains_key(blueprint_id) {
            return Err(format!("蓝图已存在，拒绝重复创建: {blueprint_id}"));
        }
        let blueprint = Blueprint {
            blueprint_id: blueprint_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            provenance: BlueprintProvenance {
                source,
                intent: String::new(),
                proposal_id: String::new(),
            },
            draft: BlueprintContent {
                app_id: app_id.into(),
                line,
                target,
                nodes: Vec::new(),
                edges: Vec::new(),
            },
            undo_stack: Vec::new(),
            revisions: Vec::new(),
            validated: None,
            materializations: Vec::new(),
            history: vec![BlueprintEvent {
                action: "created".into(),
                source,
                by: by.into(),
                at_ms,
                detail: format!("创建蓝图（应用 {app_id}，来源 {}）", source.as_label()),
            }],
            created_by: by.into(),
            at_ms,
        };
        self.blueprints.insert(blueprint_id.into(), blueprint);
        Ok(())
    }

    pub fn add_node(
        &mut self,
        blueprint_id: &str,
        node: BlueprintNode,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        check_node(&node)?;
        if node.lock.is_some() {
            return Err(format!(
                "节点 {} 不得自带锁：锁定是显式动作（lock_node）",
                node.node_id
            ));
        }
        let bp = self.blueprint_mut(blueprint_id)?;
        if bp.draft.nodes.iter().any(|n| n.node_id == node.node_id) {
            return Err(format!("节点 ID 已存在: {}", node.node_id));
        }
        if bp.draft.nodes.len() >= MAX_BLUEPRINT_NODES {
            return Err(format!(
                "蓝图节点数已达上限 {MAX_BLUEPRINT_NODES}，拒绝新增节点 {}",
                node.node_id
            ));
        }
        let detail = format!(
            "新增节点 {}（构件 {}@{}）",
            node.node_id, node.component_id, node.version
        );
        push_undo(bp, source, by, at_ms);
        bp.draft.nodes.push(node);
        bp.draft.nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        record_event(bp, "node-added", source, by, at_ms, detail);
        Ok(())
    }

    pub fn move_node(
        &mut self,
        blueprint_id: &str,
        node_id: &str,
        layout: &str,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        check_layout(layout)?;
        let bp = self.blueprint_mut(blueprint_id)?;
        if !bp.draft.nodes.iter().any(|n| n.node_id == node_id) {
            return Err(format!("节点不存在: {node_id}"));
        }
        let detail = format!("移动节点 {node_id} 至 {layout:?}");
        push_undo(bp, source, by, at_ms);
        if let Some(node) = bp.draft.nodes.iter_mut().find(|n| n.node_id == node_id) {
            node.layout = layout.to_string();
        }
        record_event(bp, "node-moved", source, by, at_ms, detail);
        Ok(())
    }

    pub fn remove_node(
        &mut self,
        blueprint_id: &str,
        node_id: &str,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        if !bp.draft.nodes.iter().any(|n| n.node_id == node_id) {
            return Err(format!("节点不存在: {node_id}"));
        }
        push_undo(bp, source, by, at_ms);
        bp.draft.nodes.retain(|n| n.node_id != node_id);
        bp.draft
            .edges
            .retain(|e| e.from_node_id != node_id && e.to_node_id != node_id);
        record_event(
            bp,
            "node-removed",
            source,
            by,
            at_ms,
            format!("移除节点 {node_id}（连带删除触及该节点的边）"),
        );
        Ok(())
    }

    pub fn connect(
        &mut self,
        blueprint_id: &str,
        edge: BlueprintEdge,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        if !is_valid_interface(&edge.interface) {
            return Err(format!("非法接口标识(应为 name@major): {:?}", edge.interface));
        }
        let bp = self.blueprint_mut(blueprint_id)?;
        let has_from = bp.draft.nodes.iter().any(|n| n.node_id == edge.from_node_id);
        let has_to = bp.draft.nodes.iter().any(|n| n.node_id == edge.to_node_id);
        if !has_from || !has_to {
            return Err(format!(
                "边 {} -> {} ({}) 的端点节点不存在",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
        }
        if bp.draft.edges.iter().any(|e| e == &edge) {
            return Err(format!(
                "边已存在: {} -> {} ({})",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
        }
        if let Some(other) = bp.draft.edges.iter().find(|e| {
            e.from_node_id == edge.from_node_id
                && e.interface == edge.interface
                && e.to_node_id != edge.to_node_id
        }) {
            return Err(format!(
                "节点 {} 的接口 {} 已显式连接到 {}——同一接口只能显式选定一个提供者",
                edge.from_node_id, edge.interface, other.to_node_id
            ));
        }
        if bp.draft.edges.len() >= MAX_BLUEPRINT_EDGES {
            return Err(format!("蓝图边数已达上限 {MAX_BLUEPRINT_EDGES}，拒绝新增边"));
        }
        let detail = format!(
            "连线 {} -> {} ({})",
            edge.from_node_id, edge.to_node_id, edge.interface
        );
        push_undo(bp, source, by, at_ms);
        bp.draft.edges.push(edge);
        bp.draft.edges.sort_by(|a, b| edge_key(a).cmp(&edge_key(b)));
        record_event(bp, "edge-connected", source, by, at_ms, detail);
        Ok(())
    }

    pub fn disconnect(
        &mut self,
        blueprint_id: &str,
        edge: &BlueprintEdge,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let Some(index) = bp.draft.edges.iter().position(|e| e == edge) else {
            return Err(format!(
                "边不存在: {} -> {} ({})",
                edge.from_node_id, edge.to_node_id, edge.interface
            ));
        };
        let detail = format!(
            "断开连线 {} -> {} ({})",
            edge.from_node_id, edge.to_node_id, edge.interface
        );
        push_undo(bp, source, by, at_ms);
        bp.draft.edges.remove(index);
        record_event(bp, "edge-disconnected", source, by, at_ms, detail);
        Ok(())
    }

    /// 显式锁定：锁作为输入写入（校验与节点一致、接口合法、摘要非空）；变更前草稿入撤销栈。
    pub fn lock_node(
        &mut self,
        blueprint_id: &str,
        node_id: &str,
        lock: NodeLock,
        source: BlueprintSource,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let Some(node) = bp.draft.nodes.iter().find(|n| n.node_id == node_id) else {
            return Err(format!("节点不存在: {node_id}"));
        };
        validate_lock(&lock, node)?;
        let detail = format!(
            "锁定节点 {node_id}（构件 {}@{}，摘要 {}）",
            lock.component_id, lock.version, lock.artifact_digest
        );
        push_undo(bp, source, by, at_ms);
        if let Some(node) = bp.draft.nodes.iter_mut().find(|n| n.node_id == node_id) {
            node.lock = Some(lock);
        }
        record_event(bp, "locked", source, by, at_ms, detail);
        Ok(())
    }

    /// 保存修订（append-only）：`rev` 递增，记录两个摘要与当时是否已验证；不清验证戳。
    pub fn save(&mut self, blueprint_id: &str, by: &str, at_ms: u64) -> Result<u64, String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let report = validate_content(&bp.space_id, &bp.draft);
        let rev = bp.revisions.len() as u64 + 1;
        let validated = bp.validated.is_some();
        bp.revisions.push(BlueprintRevision {
            rev,
            content: bp.draft.clone(),
            normalized_digest: report.normalized_digest.clone(),
            lock_digest: report.lock_digest.clone(),
            validated,
            saved_by: by.into(),
            at_ms,
        });
        let source = bp.provenance.source;
        record_event(
            bp,
            "saved",
            source,
            by,
            at_ms,
            format!(
                "保存修订 {rev}（规范化摘要 {}，锁摘要 {}，已验证 {validated}）",
                report.normalized_digest, report.lock_digest
            ),
        );
        Ok(rev)
    }

    /// 撤销：弹栈恢复上一版草稿（空栈拒绝）；清验证戳。
    pub fn undo(&mut self, blueprint_id: &str, by: &str, at_ms: u64) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let Some(previous) = bp.undo_stack.pop() else {
            return Err(format!("撤销栈为空，无可撤销操作: 蓝图 {blueprint_id}"));
        };
        bp.draft = previous;
        bp.validated = None;
        let source = bp.provenance.source;
        record_event(bp, "undo", source, by, at_ms, "撤销到上一版草稿".into());
        Ok(())
    }

    /// 重开指定修订：草稿换成该修订内容、清空撤销栈、清验证戳、记 `reopened` 事件。
    pub fn reopen(&mut self, blueprint_id: &str, rev: u64, by: &str, at_ms: u64) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let Some(revision) = bp.revisions.iter().find(|r| r.rev == rev).cloned() else {
            return Err(format!("修订不存在: 蓝图 {blueprint_id} 修订 {rev}"));
        };
        bp.draft = revision.content;
        bp.undo_stack.clear();
        bp.validated = None;
        let source = bp.provenance.source;
        record_event(
            bp,
            "reopened",
            source,
            by,
            at_ms,
            format!("重开修订 {rev}（锁摘要 {}）", revision.lock_digest),
        );
        Ok(())
    }

    // —— 验证 ——

    /// 纯计算报告（不改状态）。
    pub fn validation_report(&self, blueprint_id: &str) -> Result<ValidationReport, String> {
        let bp = self.blueprint(blueprint_id)?;
        Ok(validate_content(&bp.space_id, &bp.draft))
    }

    /// 拓扑验证：成功盖 `ValidationStamp`；失败不改变草稿、不盖戳（返回结构化报告）。
    pub fn validate(&mut self, blueprint_id: &str, by: &str, at_ms: u64) -> Result<ValidationReport, String> {
        let bp = self.blueprint(blueprint_id)?;
        let report = validate_content(&bp.space_id, &bp.draft);
        if !report.ok {
            return Ok(report);
        }
        let stamp = ValidationStamp {
            normalized_digest: report.normalized_digest.clone(),
            lock_digest: report.lock_digest.clone(),
            order: report.order.clone(),
            by: by.into(),
            at_ms,
        };
        self.stamp_validated(blueprint_id, stamp, by, at_ms)?;
        Ok(report)
    }

    /// 落验证戳（WAL `Validated` 重放与成功验证共用）：只盖戳、记事件，不重算、不因事后变化失败。
    pub fn stamp_validated(
        &mut self,
        blueprint_id: &str,
        stamp: ValidationStamp,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let bp = self.blueprint_mut(blueprint_id)?;
        let source = bp.provenance.source;
        let detail = format!(
            "验证通过（规范化摘要 {}，锁摘要 {}，顺序 {}）",
            stamp.normalized_digest,
            stamp.lock_digest,
            stamp.order.join(",")
        );
        bp.validated = Some(stamp);
        record_event(bp, "validated", source, by, at_ms, detail);
        Ok(())
    }

    // —— 按锁物化 ——

    /// 按锁物化（纯计算 + 校验；不写任何记录）：验证戳须与当前草稿两个摘要一致；逐节点（按
    /// 顺序）走 `resolve_component`（`require_verified = true`）；拒绝纯遗留资产与锁陈旧；
    /// 带授权的锁定依赖经共享助手判定；产 `AssemblyPlan` + `DeploymentManifest`。
    pub fn materialize(
        &self,
        blueprint_id: &str,
        assets: &AssetCatalog,
        market: &MarketStore,
        by: &str,
        at_ms: u64,
    ) -> Result<MaterializationRecord, String> {
        let bp = self.blueprint(blueprint_id)?;
        let Some(stamp) = &bp.validated else {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_UNVALIDATED}: 蓝图 {blueprint_id} 尚未通过拓扑验证，不得物化——须先验证"
            ));
        };
        let report = validate_content(&bp.space_id, &bp.draft);
        if !report.ok {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_UNVALIDATED}: 蓝图 {blueprint_id} 的当前草稿未通过拓扑验证（{}），不得物化",
                report.label()
            ));
        }
        if stamp.normalized_digest != report.normalized_digest || stamp.lock_digest != report.lock_digest {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_UNVALIDATED}: 蓝图 {blueprint_id} 的验证戳与当前草稿不一致（戳 {} / {}，当前 {} / {}）——须重新验证",
                stamp.normalized_digest, stamp.lock_digest, report.normalized_digest, report.lock_digest
            ));
        }
        let mut nodes_by_key: BTreeMap<String, &BlueprintNode> = BTreeMap::new();
        for node in &bp.draft.nodes {
            nodes_by_key.insert(format!("{}@{}", node.component_id, node.version), node);
        }
        let mut record_nodes = Vec::with_capacity(report.order.len());
        let mut asset_ids = Vec::with_capacity(report.order.len());
        for key in &report.order {
            let Some(node) = nodes_by_key.get(key) else {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_UNVALIDATED}: 验证顺序引用了不存在的节点键 {key}"
                ));
            };
            let Some(lock) = &node.lock else {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_UNLOCKED}: 节点 {} 尚未锁定",
                    node.node_id
                ));
            };
            // key 是经过拓扑校验的 id@version。先精确定位，再按该版的属主和摘要检查授权。
            let resolved = market.resolve_component(assets, key, &bp.space_id, true, at_ms)?;
            if resolved.organization != bp.organization {
                return Err(format!("{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 构件 {key} 与蓝图组织不一致"));
            }
            if resolved.legacy {
                return Err(format!(
                    "{AUDIT_LABEL_MARKET_VERSION}: 蓝图节点 {}（构件 {}@{}）只能引用市场版本：纯遗留资产不得作为蓝图节点——须先登记为市场版本",
                    node.node_id, node.component_id, node.version
                ));
            }
            if resolved.version != node.version {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 节点 {}（构件 {}）的锁已陈旧：锁定的版本 {} 与市场版本 {} 不一致——须重新锁定",
                    node.node_id, node.component_id, node.version, resolved.version
                ));
            }
            if resolved.artifact_digest != lock.artifact_digest {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 节点 {}（构件 {}@{}）的锁已陈旧：锁文件摘要 {} 与市场版本当前摘要 {} 不一致——须重新锁定",
                    node.node_id, node.component_id, node.version, lock.artifact_digest, resolved.artifact_digest
                ));
            }
            if resolved.organization != lock.organization || resolved.owner_space_id != lock.owner_space_id {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 节点 {}（构件 {}@{}）的锁已陈旧：锁文件归属（组织 {}，属主空间 {}）与市场版本（组织 {}，属主空间 {}）不一致——须重新锁定",
                    node.node_id,
                    node.component_id,
                    node.version,
                    lock.organization,
                    lock.owner_space_id,
                    resolved.organization,
                    resolved.owner_space_id
                ));
            }
            // F-4：许可证也在锁内复核——10.1 允许对受控版本再次补录三项（许可证 / 来源 / 质量），
            // 锁是当时的合规快照，市场当前许可证变了就必须重新锁定，不能静默通过。
            if resolved.license.as_ref() != Some(&lock.license) {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 节点 {}（构件 {}@{}）的锁已陈旧：锁文件许可证 {} 与市场版本当前许可证 {} 不一致——须重新锁定",
                    node.node_id,
                    node.component_id,
                    node.version,
                    lock.license.license_id,
                    resolved
                        .license
                        .as_ref()
                        .map(|l| l.license_id.as_str())
                        .unwrap_or("（无")
                ));
            }
            for dep in &lock.dependencies {
                let Some(grant_id) = dep.grant_id.as_deref() else {
                    continue;
                };
                let dep_key = version_key(&dep.component_id, &dep.version);
                if let Some(dep_market) = market.versions.get(&dep_key) {
                    if dep_market.artifact_digest != dep.artifact_digest {
                        return Err(format!(
                            "{AUDIT_LABEL_BLUEPRINT_STALE_LOCK}: 节点 {}（构件 {}@{}）的锁定依赖 {dep_key} 已陈旧：锁文件摘要 {} 与市场版本当前摘要 {} 不一致——须重新锁定",
                            node.node_id,
                            node.component_id,
                            node.version,
                            dep.artifact_digest,
                            dep_market.artifact_digest
                        ));
                    }
                }
                market.check_dependency_grant(
                    key,
                    &lock.organization,
                    &bp.space_id,
                    &dep.component_id,
                    &dep.version,
                    grant_id,
                    at_ms,
                    "物化",
                )?;
            }
            record_nodes.push(MaterializedNode {
                node_id: node.node_id.clone(),
                component_id: node.component_id.clone(),
                version: node.version.clone(),
                artifact_digest: resolved.artifact_digest.clone(),
                grant_id: resolved.grant_id.clone(),
            });
            // 仅单版本保持旧计划的裸 ID，后续登记也不会改变其指向。
            asset_ids.push(if assets.has_multiple(&node.component_id) {
                key.clone()
            } else {
                node.component_id.clone()
            });
        }
        let plan = AssemblyPlan {
            app_id: bp.draft.app_id.clone(),
            space_id: bp.space_id.clone(),
            line: bp.draft.line,
            component_asset_ids: asset_ids,
            target: bp.draft.target,
        };
        let manifest = plan
            .build_deployment_in_market(assets, market, true, at_ms)
            .map_err(|e| e.to_string())?;
        // F-5：修订号只在最近一条修订的两个摘要与本次物化的摘要一致时才取该修订号——草稿在保存
        // 之后又被编辑过（摘要已变）时记 0，避免 `record_rev` 指向内容不同的修订。
        let rev = bp
            .revisions
            .last()
            .filter(|r| {
                r.normalized_digest == report.normalized_digest && r.lock_digest == report.lock_digest
            })
            .map(|r| r.rev)
            .unwrap_or(0);
        Ok(MaterializationRecord {
            blueprint_id: blueprint_id.into(),
            rev,
            normalized_digest: report.normalized_digest.clone(),
            lock_digest: report.lock_digest.clone(),
            order: report.order.clone(),
            nodes: record_nodes,
            plan,
            manifest,
            by: by.into(),
            at_ms,
        })
    }

    /// 追加物化记录（append-only；只做结构自洽校验——重放不得因事后撤回 / 过期而失败）。
    pub fn append_materialization(
        &mut self,
        blueprint_id: &str,
        record: MaterializationRecord,
        by: &str,
        at_ms: u64,
    ) -> Result<usize, String> {
        if record.blueprint_id != blueprint_id {
            return Err(format!(
                "物化记录的蓝图 ID {} 与目标蓝图 {blueprint_id} 不一致",
                record.blueprint_id
            ));
        }
        if record.normalized_digest.is_empty() || record.lock_digest.is_empty() {
            return Err("物化记录缺少规范化摘要或锁摘要".into());
        }
        if record
            .nodes
            .iter()
            .any(|n| n.node_id.is_empty() || n.artifact_digest.is_empty())
        {
            return Err("物化记录节点字段不完整".into());
        }
        let bp = self.blueprint_mut(blueprint_id)?;
        let index = bp.materializations.len();
        bp.materializations.push(record);
        let source = bp.provenance.source;
        let node_count = bp.materializations[index].nodes.len();
        record_event(
            bp,
            "materialized",
            source,
            by,
            at_ms,
            format!("按锁物化（记录序号 {index}，{node_count} 个节点）"),
        );
        Ok(index)
    }

    // —— 比较 ——

    fn content_at(&self, bp: &Blueprint, rev: u64) -> Result<BlueprintContent, String> {
        if rev == 0 {
            return Ok(bp.draft.clone());
        }
        bp.revisions
            .iter()
            .find(|r| r.rev == rev)
            .map(|r| r.content.clone())
            .ok_or_else(|| format!("修订不存在: 蓝图 {} 修订 {rev}", bp.blueprint_id))
    }

    /// 修订间 diff（`rev = 0` 为当前草稿）。
    pub fn diff(&self, blueprint_id: &str, from_rev: u64, to_rev: u64) -> Result<BlueprintDiff, String> {
        let bp = self.blueprint(blueprint_id)?;
        let from = self.content_at(bp, from_rev)?;
        let to = self.content_at(bp, to_rev)?;
        let from_report = validate_content(&bp.space_id, &from);
        let to_report = validate_content(&bp.space_id, &to);

        let from_nodes: BTreeMap<&str, &BlueprintNode> =
            from.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
        let to_nodes: BTreeMap<&str, &BlueprintNode> =
            to.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
        let mut added_nodes = Vec::new();
        let mut removed_nodes = Vec::new();
        let mut changed_nodes = Vec::new();
        for (id, node) in &to_nodes {
            match from_nodes.get(id) {
                None => added_nodes.push((*id).to_string()),
                Some(old) => {
                    if summarize_node(old) != summarize_node(node) {
                        changed_nodes.push(NodeChange {
                            node_id: (*id).to_string(),
                            from: summarize_node(old),
                            to: summarize_node(node),
                        });
                    }
                }
            }
        }
        for id in from_nodes.keys() {
            if !to_nodes.contains_key(id) {
                removed_nodes.push((*id).to_string());
            }
        }
        let from_edges: BTreeSet<BlueprintEdge> = from.edges.iter().cloned().collect();
        let to_edges: BTreeSet<BlueprintEdge> = to.edges.iter().cloned().collect();
        let added_edges: Vec<BlueprintEdge> = to_edges.difference(&from_edges).cloned().collect();
        let removed_edges: Vec<BlueprintEdge> = from_edges.difference(&to_edges).cloned().collect();
        Ok(BlueprintDiff {
            from_rev,
            to_rev,
            from_normalized_digest: from_report.normalized_digest.clone(),
            to_normalized_digest: to_report.normalized_digest.clone(),
            from_lock_digest: from_report.lock_digest.clone(),
            to_lock_digest: to_report.lock_digest.clone(),
            normalized_identical: from_report.normalized_digest == to_report.normalized_digest,
            lock_identical: from_report.lock_digest == to_report.lock_digest,
            added_nodes,
            removed_nodes,
            changed_nodes,
            added_edges,
            removed_edges,
        })
    }

    /// 比较某条物化记录与当前草稿（`rev = None`）或指定修订的运行输入。
    pub fn compare_materialization(
        &self,
        blueprint_id: &str,
        rev: Option<u64>,
        index: usize,
    ) -> Result<MaterializationComparison, String> {
        let bp = self.blueprint(blueprint_id)?;
        let Some(record) = bp.materializations.get(index) else {
            return Err(format!(
                "物化记录不存在: 蓝图 {blueprint_id} 序号 {index}（现有 {} 条）",
                bp.materializations.len()
            ));
        };
        let content = match rev {
            Some(r) => self.content_at(bp, r)?,
            None => bp.draft.clone(),
        };
        let report = validate_content(&bp.space_id, &content);
        let current_nodes: BTreeMap<&str, &BlueprintNode> =
            content.nodes.iter().map(|n| (n.node_id.as_str(), n)).collect();
        let mut nodes = Vec::with_capacity(record.nodes.len());
        let mut expected_ids: BTreeSet<&str> = BTreeSet::new();
        let mut all_match = true;
        for expected in &record.nodes {
            expected_ids.insert(expected.node_id.as_str());
            let expected_input = NodeInput {
                node_id: expected.node_id.clone(),
                component_id: expected.component_id.clone(),
                version: expected.version.clone(),
                artifact_digest: expected.artifact_digest.clone(),
            };
            let actual = current_nodes
                .get(expected.node_id.as_str())
                .and_then(|n| node_input(n));
            let matches = actual.as_ref() == Some(&expected_input);
            if !matches {
                all_match = false;
            }
            nodes.push(NodeComparison {
                node_id: expected.node_id.clone(),
                expected: expected_input,
                actual,
                matches,
            });
        }
        let extra_nodes: Vec<String> = current_nodes
            .keys()
            .filter(|id| !expected_ids.contains(*id))
            .map(|id| (*id).to_string())
            .collect();
        let blueprint_digest_match = report.normalized_digest == record.normalized_digest;
        let lock_digest_match = report.lock_digest == record.lock_digest;
        let order_match = report.order == record.order;
        let identical = blueprint_digest_match
            && lock_digest_match
            && order_match
            && all_match
            && extra_nodes.is_empty();
        Ok(MaterializationComparison {
            index,
            record_rev: record.rev,
            blueprint_digest_match,
            lock_digest_match,
            order_match,
            expected_order: record.order.clone(),
            actual_order: report.order.clone(),
            nodes,
            extra_nodes,
            identical,
        })
    }

    // —— 候选推荐与经确认生成蓝图 ——

    /// 确定性候选推荐（纯计算）：只在显式 `required_interfaces` 上匹配；不做自然语言解析 / AI。
    #[allow(clippy::too_many_arguments)]
    pub fn recommend(
        market: &MarketStore,
        organization: &str,
        space_id: &str,
        intent: &str,
        required_interfaces: &[String],
        visible_spaces: Option<&BTreeSet<String>>,
        by: &str,
        at_ms: u64,
    ) -> Result<RecommendationProposal, String> {
        if !is_safe_id(organization, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!("推荐所属组织非法: {organization:?}"));
        }
        if !is_safe_id(space_id, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!("推荐所属空间非法: {space_id:?}"));
        }
        if intent.trim().is_empty() {
            return Err("业务意图不能为空".into());
        }
        if intent.len() > MAX_BLUEPRINT_INTENT_BYTES {
            return Err(format!("业务意图超过 {MAX_BLUEPRINT_INTENT_BYTES} 字节上限"));
        }
        if by.trim().is_empty() || by.len() > MAX_MARKET_TEXT_BYTES {
            return Err(format!("推荐人不能为空且不得超过 {MAX_MARKET_TEXT_BYTES} 字节"));
        }
        if required_interfaces.is_empty() {
            return Err("必需接口不能为空——推荐只在显式必需接口上进行".into());
        }
        if required_interfaces.len() > MAX_BLUEPRINT_REQUIRED_INTERFACES {
            return Err(format!(
                "必需接口数 {} 超过上限 {MAX_BLUEPRINT_REQUIRED_INTERFACES}",
                required_interfaces.len()
            ));
        }
        let mut required: Vec<String> = Vec::with_capacity(required_interfaces.len());
        let mut seen = BTreeSet::new();
        for iface in required_interfaces {
            if !is_valid_interface(iface) {
                return Err(format!("非法必需接口标识(应为 name@major): {iface:?}"));
            }
            if !seen.insert(iface.clone()) {
                return Err(format!("必需接口重复: {iface}"));
            }
            required.push(iface.clone());
        }
        required.sort();

        let visible = |space: &str| -> bool {
            space == space_id || visible_spaces.map_or(true, |set| set.contains(space))
        };

        // 1) 候选 = 本组织、受控、可执行、provides 命中至少一个必需接口、属主空间可见；同构件多
        //    版本取最近登记（同刻取版本串字典序最大）。
        let mut chosen: BTreeMap<&str, &ComponentVersion> = BTreeMap::new();
        for record in market.versions.values() {
            if record.organization != organization
                || record.status != VersionStatus::Controlled
                || !record.category.executable()
                || !visible(&record.space_id)
                || !required
                    .iter()
                    .any(|r| record.interfaces.provides.iter().any(|p| p == r))
            {
                continue;
            }
            let replace = match chosen.get(record.component_id.as_str()) {
                None => true,
                Some(previous) => {
                    (record.at_ms, record.version.as_str())
                        > (previous.at_ms, previous.version.as_str())
                }
            };
            if replace {
                chosen.insert(record.component_id.as_str(), record);
            }
        }

        let covered_of = |record: &ComponentVersion| -> (Vec<String>, Vec<String>) {
            let mut covered = Vec::new();
            let mut missing = Vec::new();
            for iface in &required {
                if record.interfaces.provides.iter().any(|p| p == iface) {
                    covered.push(iface.clone());
                } else {
                    missing.push(iface.clone());
                }
            }
            (covered, missing)
        };

        let mut candidates: Vec<RecommendedCandidate> = Vec::with_capacity(chosen.len());
        for record in chosen.values() {
            let (covered, missing) = covered_of(record);
            let needs_grant = record.space_id != space_id;
            // 替代：本组织可见、provides 命中任一必需接口的其它版本，给出未选原因。
            let mut alternatives = Vec::new();
            for other in market.versions.values() {
                if other.organization != organization
                    || (other.component_id == record.component_id && other.version == record.version)
                    || !visible(&other.space_id)
                    || !required
                        .iter()
                        .any(|r| other.interfaces.provides.iter().any(|p| p == r))
                {
                    continue;
                }
                let reason = if other.component_id == record.component_id {
                    format!(
                        "同构件 {} 已选更近登记的受控版本 {}@{}（未选 {}@{}）",
                        other.component_id, record.component_id, record.version, other.component_id, other.version
                    )
                } else if other.status == VersionStatus::Draft {
                    format!(
                        "构件 {}@{} 尚未受控（须先晋升为受控版本）",
                        other.component_id, other.version
                    )
                } else if other.status == VersionStatus::Revoked {
                    format!("构件 {}@{} 已撤回", other.component_id, other.version)
                } else if !other.category.executable() {
                    format!(
                        "构件 {}@{} 类别为{}，不可执行",
                        other.component_id,
                        other.version,
                        other.category.name()
                    )
                } else {
                    let (other_covered, _) = covered_of(other);
                    if other_covered.len() < covered.len() {
                        format!(
                            "构件 {}@{} 覆盖必需接口 {} 个，少于已选版本 {} 个",
                            other.component_id,
                            other.version,
                            other_covered.len(),
                            covered.len()
                        )
                    } else {
                        format!(
                            "构件 {}@{} 排序靠后（需跨空间授权或构件 ID 字典序靠后）",
                            other.component_id, other.version
                        )
                    }
                };
                alternatives.push(RecommendationAlternative {
                    component_id: other.component_id.clone(),
                    version: other.version.clone(),
                    artifact_digest: other.artifact_digest.clone(),
                    reason,
                });
            }
            alternatives.sort_by(|a, b| {
                (a.component_id.as_str(), a.version.as_str())
                    .cmp(&(b.component_id.as_str(), b.version.as_str()))
            });

            // 取舍：缺失的必需接口与跨空间授权（只读复用 design::Tradeoff）。
            let mut tradeoffs = Vec::new();
            for iface in &missing {
                tradeoffs.push(Tradeoff {
                    option: format!("选择候选 {}@{}", record.component_id, record.version),
                    cost: format!("缺少必需接口 {iface}，须由其它构件补齐或调整依赖"),
                    rationale: format!(
                        "{} 覆盖 {} 个必需接口，缺失项已逐项列出",
                        record.component_id,
                        covered.len()
                    ),
                });
            }
            if needs_grant {
                tradeoffs.push(Tradeoff {
                    option: format!(
                        "复用跨空间构件 {}@{}（属主空间 {}）",
                        record.component_id, record.version, record.space_id
                    ),
                    cost: "须按组织取得覆盖该版本摘要的有效授权，物化时逐节点判定".into(),
                    rationale: "另一项目按版本复用，跨空间授权在物化时判定".into(),
                });
            }
            if !alternatives.is_empty() {
                tradeoffs.push(Tradeoff {
                    option: format!("选定 {}@{}", record.component_id, record.version),
                    cost: format!(
                        "放弃其它 {} 个提供相关接口的版本（已列出未选原因）",
                        alternatives.len()
                    ),
                    rationale: "按排序规则取覆盖最全、无需授权、构件 ID 靠前的版本".into(),
                });
            }
            if tradeoffs.is_empty() {
                tradeoffs.push(Tradeoff {
                    option: format!("锁定 {}@{}", record.component_id, record.version),
                    cost: "须显式锁定并拓扑验证通过后方可物化".into(),
                    rationale: "覆盖全部必需接口且无需跨空间授权".into(),
                });
            }
            for tradeoff in &tradeoffs {
                tradeoff.validate()?;
            }
            candidates.push(RecommendedCandidate {
                component_id: record.component_id.clone(),
                version: record.version.clone(),
                artifact_digest: record.artifact_digest.clone(),
                category: record.category,
                owner_space_id: record.space_id.clone(),
                covered,
                missing,
                needs_grant,
                dependencies: record.dependencies.clone(),
                alternatives,
                tradeoffs,
            });
        }
        candidates.sort_by(|a, b| {
            b.covered
                .len()
                .cmp(&a.covered.len())
                .then_with(|| a.missing.len().cmp(&b.missing.len()))
                .then_with(|| a.needs_grant.cmp(&b.needs_grant))
                .then_with(|| a.component_id.cmp(&b.component_id))
        });

        // 无任何候选覆盖的必需接口
        let covered_union: BTreeSet<&str> = candidates
            .iter()
            .flat_map(|c| c.covered.iter().map(String::as_str))
            .collect();
        let uncovered: Vec<String> = required
            .iter()
            .filter(|iface| !covered_union.contains(iface.as_str()))
            .cloned()
            .collect();

        let mut proposal = RecommendationProposal {
            proposal_id: String::new(),
            organization: organization.into(),
            space_id: space_id.into(),
            intent: intent.into(),
            required_interfaces: required,
            candidates,
            uncovered,
            rule: RECOMMEND_RULE.into(),
            by: by.into(),
            at_ms,
        };
        proposal.proposal_id = derive_proposal_id(&proposal);
        Ok(proposal)
    }

    /// 提案落账（append-only；按提案 ID 幂等）。
    pub fn save_proposal(&mut self, proposal: RecommendationProposal) -> Result<String, String> {
        if !is_safe_id(&proposal.proposal_id, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!("提案 ID 非法: {:?}", proposal.proposal_id));
        }
        if proposal.proposal_id != derive_proposal_id(&proposal) {
            return Err(format!(
                "提案 {} 的 ID 与内容摘要不一致——提案须由 recommend 确定性生成",
                proposal.proposal_id
            ));
        }
        if self.proposals.contains_key(&proposal.proposal_id) {
            return Ok(proposal.proposal_id.clone());
        }
        let id = proposal.proposal_id.clone();
        self.proposals.insert(id.clone(), proposal);
        Ok(id)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_from_proposal_recorded(
        &mut self,
        proposal_id: &str,
        organization: &str,
        space_id: &str,
        blueprint_id: &str,
        app_id: &str,
        line: LineKind,
        target: DeployTarget,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let Some(proposal) = self.proposals.get(proposal_id).cloned() else {
            return Err(format!("{AUDIT_LABEL_BLUEPRINT_PROPOSAL}: 提案不存在: {proposal_id}"));
        };
        if proposal.organization != organization || proposal.space_id != space_id {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_PROPOSAL}: 提案 {proposal_id} 属于组织 {} 空间 {}，与请求组织 {organization} 空间 {space_id} 不一致",
                proposal.organization, proposal.space_id
            ));
        }
        if !proposal.uncovered.is_empty() {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_MISSING}: 提案 {proposal_id} 有未覆盖的必需接口: {}——须先补齐或调整必需接口，不得生成不完整蓝图",
                proposal.uncovered.join("、")
            ));
        }
        if self.blueprints.contains_key(blueprint_id) {
            return Err(format!("蓝图已存在，拒绝重复创建: {blueprint_id}"));
        }
        let mut nodes: Vec<BlueprintNode> = proposal
            .candidates
            .iter()
            .map(|c| BlueprintNode {
                node_id: c.component_id.clone(),
                component_id: c.component_id.clone(),
                version: c.version.clone(),
                layout: String::new(),
                lock: None,
            })
            .collect();
        nodes.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        self.create(
            blueprint_id,
            organization,
            space_id,
            app_id,
            line,
            target,
            BlueprintSource::Recommendation,
            by,
            at_ms,
        )?;
        let bp = self.blueprint_mut(blueprint_id)?;
        bp.provenance.intent = proposal.intent.clone();
        bp.provenance.proposal_id = proposal_id.into();
        bp.draft.nodes = nodes;
        let source = bp.provenance.source;
        record_event(
            bp,
            "from-proposal",
            source,
            by,
            at_ms,
            format!(
                "经确认由提案 {proposal_id} 生成（{} 个未锁定节点；之后为普通可编辑蓝图）",
                bp.draft.nodes.len()
            ),
        );
        Ok(())
    }

    /// 经确认从提案生成蓝图：提案须存在、同组织同空间、`uncovered` 为空、每个候选版本仍受控
    /// 且摘要未变；生成未锁定的普通可编辑蓝图。
    #[allow(clippy::too_many_arguments)]
    pub fn create_from_proposal(
        &mut self,
        proposal_id: &str,
        organization: &str,
        space_id: &str,
        blueprint_id: &str,
        app_id: &str,
        line: LineKind,
        target: DeployTarget,
        market: &MarketStore,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        let Some(proposal) = self.proposals.get(proposal_id).cloned() else {
            return Err(format!("{AUDIT_LABEL_BLUEPRINT_PROPOSAL}: 提案不存在: {proposal_id}"));
        };
        if proposal.organization != organization || proposal.space_id != space_id {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_PROPOSAL}: 提案 {proposal_id} 属于组织 {} 空间 {}，与请求组织 {organization} 空间 {space_id} 不一致",
                proposal.organization, proposal.space_id
            ));
        }
        if !proposal.uncovered.is_empty() {
            return Err(format!(
                "{AUDIT_LABEL_BLUEPRINT_MISSING}: 提案 {proposal_id} 有未覆盖的必需接口: {}——须先补齐或调整必需接口，不得生成不完整蓝图",
                proposal.uncovered.join("、")
            ));
        }
        for candidate in &proposal.candidates {
            let key = version_key(&candidate.component_id, &candidate.version);
            let Some(record) = market.versions.get(&key) else {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_PROPOSAL}: 提案 {proposal_id} 已陈旧：候选 {key} 已不存在（提案摘要 {}）",
                    candidate.artifact_digest
                ));
            };
            if record.status != VersionStatus::Controlled
                || record.artifact_digest != candidate.artifact_digest
            {
                return Err(format!(
                    "{AUDIT_LABEL_BLUEPRINT_STALE_PROPOSAL}: 提案 {proposal_id} 已陈旧：候选 {key} 不再受控或摘要已变化（提案摘要 {}，市场状态 {} 摘要 {}）",
                    candidate.artifact_digest,
                    record.status.as_label(),
                    record.artifact_digest
                ));
            }
        }
        self.create_from_proposal_recorded(
            proposal_id,
            organization,
            space_id,
            blueprint_id,
            app_id,
            line,
            target,
            by,
            at_ms,
        )
    }

    // —— WAL 内层操作（重放与写路径共用，镜像 store 方法） ——

    /// 应用一条蓝图 WAL 内层操作：重放臂与 daemon 写路径调同一 store 方法。
    /// `Validated` 只盖戳、`Materialize` 只追加记录、`Lock` 按记录原样写入、`FromProposal` 只按
    /// 已落账提案重建——重放不得因事后撤回 / 过期而失败。
    pub fn apply_op(
        &mut self,
        blueprint_id: &str,
        op: &BlueprintWalOp,
        by: &str,
        at_ms: u64,
    ) -> Result<(), String> {
        match op {
            BlueprintWalOp::Create {
                organization,
                space_id,
                app_id,
                line,
                target,
                source,
            } => self.create(
                blueprint_id,
                organization,
                space_id,
                app_id,
                *line,
                *target,
                *source,
                by,
                at_ms,
            ),
            BlueprintWalOp::NodeAdd { node, source } => {
                self.add_node(blueprint_id, node.clone(), *source, by, at_ms)
            }
            BlueprintWalOp::NodeMove { node_id, layout, source } => {
                self.move_node(blueprint_id, node_id, layout, *source, by, at_ms)
            }
            BlueprintWalOp::NodeRemove { node_id, source } => {
                self.remove_node(blueprint_id, node_id, *source, by, at_ms)
            }
            BlueprintWalOp::EdgeConnect { edge, source } => {
                self.connect(blueprint_id, edge.clone(), *source, by, at_ms)
            }
            BlueprintWalOp::EdgeRemove { edge, source } => {
                self.disconnect(blueprint_id, edge, *source, by, at_ms)
            }
            BlueprintWalOp::Lock { node_id, lock, source } => {
                self.lock_node(blueprint_id, node_id, lock.clone(), *source, by, at_ms)
            }
            BlueprintWalOp::Save => self.save(blueprint_id, by, at_ms).map(|_| ()),
            BlueprintWalOp::Undo => self.undo(blueprint_id, by, at_ms),
            BlueprintWalOp::Reopen { rev } => self.reopen(blueprint_id, *rev, by, at_ms),
            BlueprintWalOp::Validated { stamp } => {
                self.stamp_validated(blueprint_id, stamp.clone(), by, at_ms)
            }
            BlueprintWalOp::Materialize { record } => self
                .append_materialization(blueprint_id, record.clone(), by, at_ms)
                .map(|_| ()),
            BlueprintWalOp::ProposalSave { proposal } => {
                self.save_proposal(proposal.clone()).map(|_| ())
            }
            BlueprintWalOp::FromProposal {
                organization,
                space_id,
                proposal_id,
                app_id,
                line,
                target,
            } => self.create_from_proposal_recorded(
                proposal_id,
                organization,
                space_id,
                blueprint_id,
                app_id,
                *line,
                *target,
                by,
                at_ms,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(dead_code)]
    // 夹具与 market.rs 测试逐字同源：本册只用到其中一部分，未用到的辅助与导入在此放行。
    #![allow(unused_imports)]

    // 与 market.rs 测试夹具逐字同源（08.2 前置链 + 市场记录夹具），避免两份拷贝漂移。
    include!("blueprint_fixtures.rs");

    use crate::assets::{AssetCatalog, AssetKind};
    use crate::build::BuildStore;
    use crate::design::DesignStore;
    use crate::dsl::DslInterfaces;
    use crate::market::{
        ComponentCategory, ComponentVersion, ConsumptionInput, DependencyRef, GrantRecord,
        GrantTarget, LegacySupplement, LicenseRef, MarketStore, QualityRef, SourceRef,
        VersionStatus, AUDIT_LABEL_MARKET_GRANT, AUDIT_LABEL_MARKET_GRANT_EXPIRED,
        AUDIT_LABEL_MARKET_NON_EXECUTABLE, AUDIT_LABEL_MARKET_REVOKED,
        AUDIT_LABEL_MARKET_UNVERIFIED, AUDIT_LABEL_MARKET_VERSION,
    };
    use crate::provenance::ToolIdentity;
    use crate::requirements::RequirementStore;
    use crate::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp};

    const BUS: &str = "core.bus@1";
    const UI: &str = "app.ui@1";

    // —— 蓝图侧市场 / 资产夹具 ——

    fn asset_record(id: &str, ver: &str, space: &str) -> AssetRecord {
        AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: id.into(),
            version: ver.into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            space_id: space.into(),
            shared_verified: false,
            tags: vec![],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bp_version(
        id: &str,
        ver: &str,
        digest: &str,
        provides: &[&str],
        requires: &[&str],
        deps: Vec<DependencyRef>,
        space: &str,
        category: ComponentCategory,
        at_ms: u64,
    ) -> ComponentVersion {
        ComponentVersion {
            component_id: id.into(),
            version: ver.into(),
            organization: ORG.into(),
            space_id: space.into(),
            category,
            name: format!("{id} 构件"),
            artifact_digest: digest.into(),
            interfaces: DslInterfaces {
                provides: provides.iter().map(|s| s.to_string()).collect(),
                requires: requires.iter().map(|s| s.to_string()).collect(),
            },
            inputs: vec!["sensor.raw@1".into()],
            outputs: vec!["sensor.out@1".into()],
            properties: vec!["schema/config.json".into()],
            entrypoint: if category.executable() { Some("hook.sh".into()) } else { None },
            dependencies: deps,
            license: None,
            source: None,
            quality: None,
            status: VersionStatus::Draft,
            registered_by: "alice".into(),
            at_ms,
            history: Vec::new(),
        }
    }

    /// 市场 + 资产目录 + 报告闸门前置链。
    struct World {
        fx: Fixture,
        market: MarketStore,
        assets: AssetCatalog,
    }

    impl World {
        fn new() -> Self {
            World {
                fx: fixture(),
                market: MarketStore::default(),
                assets: AssetCatalog::default(),
            }
        }

        /// 为制品摘要补一条当前有效通过构建（按 id+版本命名；重复调用幂等）。
        fn covered(&mut self, digest: &str, tag: &str) {
            let build_id = format!("bld-{tag}");
            if self.fx.builds.builds.contains_key(&build_id) {
                return;
            }
            let at = 4_000 + self.fx.builds.builds.len() as u64 * 100;
            covered_build(
                &mut self.fx.builds,
                &mut self.fx.designs,
                &self.fx.reqs,
                &build_id,
                digest,
                at,
            );
        }

        /// 登记 + 补录（草稿态）；同 ID 只登记一条资产记录。
        #[allow(clippy::too_many_arguments)]
        fn register(
            &mut self,
            id: &str,
            ver: &str,
            digest: &str,
            provides: &[&str],
            requires: &[&str],
            deps: Vec<DependencyRef>,
            space: &str,
            category: ComponentCategory,
            at_ms: u64,
        ) {
            let tag = format!("{id}-{ver}");
            self.covered(digest, &tag);
            if !self.assets.assets.contains_key(id) {
                self.assets.register(asset_record(id, ver, space)).unwrap();
            }
            self.market
                .register_version(
                    &self.assets,
                    bp_version(id, ver, digest, provides, requires, deps, space, category, at_ms),
                )
                .unwrap();
            self.market
                .supplement_version(
                    &self.fx.builds,
                    id,
                    ver,
                    license(),
                    source(),
                    quality_of(&format!("bld-{tag}")),
                    "alice",
                    6_000,
                )
                .unwrap();
        }

        fn promote(&mut self, id: &str, ver: &str) {
            self.market
                .promote_version(
                    &self.fx.builds,
                    &self.fx.designs,
                    &self.fx.reqs,
                    id,
                    ver,
                    "alice",
                    6_500,
                )
                .unwrap();
        }

        fn controlled(
            &mut self,
            id: &str,
            ver: &str,
            digest: &str,
            provides: &[&str],
            requires: &[&str],
        ) {
            self.register(
                id,
                ver,
                digest,
                provides,
                requires,
                Vec::new(),
                SPACE,
                ComponentCategory::Business,
                5_000,
            );
            self.promote(id, ver);
        }
    }

    fn create_bp(store: &mut BlueprintStore, id: &str, space: &str, source: BlueprintSource) {
        store
            .create(
                id,
                ORG,
                space,
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                source,
                "alice",
                1_000,
            )
            .unwrap();
    }

    fn node_as(node_id: &str, component_id: &str, ver: &str, layout: &str) -> BlueprintNode {
        BlueprintNode {
            node_id: node_id.into(),
            component_id: component_id.into(),
            version: ver.into(),
            layout: layout.into(),
            lock: None,
        }
    }

    fn node(id: &str, ver: &str, layout: &str) -> BlueprintNode {
        node_as(id, id, ver, layout)
    }

    fn edge(from: &str, to: &str, interface: &str) -> BlueprintEdge {
        BlueprintEdge {
            from_node_id: from.into(),
            to_node_id: to.into(),
            interface: interface.into(),
        }
    }

    fn add_locked(
        store: &mut BlueprintStore,
        bp: &str,
        id: &str,
        ver: &str,
        world: &World,
        by: &str,
        at_ms: u64,
    ) {
        store
            .add_node(bp, node(id, ver, ""), BlueprintSource::Cli, by, at_ms)
            .unwrap();
        let lock = lock_from_market(&world.market, id, ver, by, at_ms).unwrap();
        store
            .lock_node(bp, id, lock, BlueprintSource::Cli, by, at_ms)
            .unwrap();
    }

    /// core（提供 BUS）+ core2（同样提供 BUS）+ app（提供 UI，需要 BUS）。
    fn three_component_world() -> World {
        let mut world = World::new();
        world.controlled("core", "1.0.0", "sha256:core", &[BUS], &[]);
        world.controlled("core2", "1.0.0", "sha256:core2", &[BUS], &[]);
        world.controlled("app", "1.0.0", "sha256:app", &[UI], &[BUS]);
        world
    }

    // —— 规范化与摘要 ——

    #[test]
    fn normalized_digest_is_independent_of_operation_order_author_time_and_source() {
        let world = three_component_world();

        // 画布：carol 拖入、连线、再锁定；layout 各不相同
        let mut canvas = BlueprintStore::default();
        create_bp(&mut canvas, "bp-1", SPACE, BlueprintSource::Canvas);
        canvas
            .add_node("bp-1", node("core", "1.0.0", "10,20"), BlueprintSource::Canvas, "carol", 2_000)
            .unwrap();
        canvas
            .add_node("bp-1", node("app", "1.0.0", "30,40"), BlueprintSource::Canvas, "carol", 2_010)
            .unwrap();
        canvas
            .connect("bp-1", edge("app", "core", BUS), BlueprintSource::Canvas, "carol", 2_020)
            .unwrap();
        canvas
            .add_node("bp-1", node("core2", "1.0.0", "50,60"), BlueprintSource::Canvas, "carol", 2_030)
            .unwrap();
        canvas
            .move_node("bp-1", "core2", "55,65", BlueprintSource::Canvas, "carol", 2_040)
            .unwrap();
        for (idx, id) in ["core", "app", "core2"].into_iter().enumerate() {
            let lock = lock_from_market(&world.market, id, "1.0.0", "carol", 2_100 + idx as u64).unwrap();
            canvas
                .lock_node("bp-1", id, lock, BlueprintSource::Canvas, "carol", 2_100 + idx as u64)
                .unwrap();
        }

        // CLI：alice 换个顺序（先加 core2、最后 core），作者与时刻都不同
        let mut cli = BlueprintStore::default();
        create_bp(&mut cli, "bp-1", SPACE, BlueprintSource::Cli);
        cli.add_node("bp-1", node("core2", "1.0.0", ""), BlueprintSource::Cli, "alice", 9_000)
            .unwrap();
        cli.add_node("bp-1", node("app", "1.0.0", ""), BlueprintSource::Cli, "alice", 9_010)
            .unwrap();
        cli.add_node("bp-1", node("core", "1.0.0", ""), BlueprintSource::Cli, "alice", 9_020)
            .unwrap();
        for (idx, id) in ["app", "core2", "core"].into_iter().enumerate() {
            let lock = lock_from_market(&world.market, id, "1.0.0", "alice", 9_100 + idx as u64).unwrap();
            cli.lock_node("bp-1", id, lock, BlueprintSource::Cli, "alice", 9_100 + idx as u64)
                .unwrap();
        }
        cli.connect("bp-1", edge("app", "core", BUS), BlueprintSource::Cli, "alice", 9_200)
            .unwrap();

        let a = canvas.blueprint("bp-1").unwrap();
        let b = cli.blueprint("bp-1").unwrap();
        assert_eq!(a.normalized_digest(), b.normalized_digest());
        assert_eq!(a.lock_digest(), b.lock_digest());
        assert_eq!(a.normalized_digest().len(), 64);
        // 节点 / 边在每次变更后保持有序
        let ids: Vec<&str> = a.draft.nodes.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(ids, vec!["app", "core", "core2"]);
        assert_eq!(a.draft.edges, vec![edge("app", "core", BUS)]);
        assert_eq!(a.provenance.source, BlueprintSource::Canvas);
        assert_eq!(b.provenance.source, BlueprintSource::Cli);

        // 重新锁定（换人、换时刻）不改变两个摘要：locked_by / locked_at_ms 不参与
        let before = (a.normalized_digest(), a.lock_digest());
        let relock = lock_from_market(&world.market, "core", "1.0.0", "dave", 12_000).unwrap();
        cli.lock_node("bp-1", "core", relock, BlueprintSource::Cli, "dave", 12_000)
            .unwrap();
        let c = cli.blueprint("bp-1").unwrap();
        assert_eq!((c.normalized_digest(), c.lock_digest()), before);

        // 摘要随真实内容变化
        cli.disconnect("bp-1", &edge("app", "core", BUS), BlueprintSource::Cli, "alice", 12_100)
            .unwrap();
        assert_ne!(cli.blueprint("bp-1").unwrap().normalized_digest(), before.0);
    }

    #[test]
    fn layout_is_excluded_from_digests_and_bounded() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Canvas);
        add_locked(&mut store, "bp-1", "core", "1.0.0", &world, "alice", 2_000);
        let before = store.blueprint("bp-1").unwrap().normalized_digest();

        store
            .move_node("bp-1", "core", "x=1,y=2", BlueprintSource::Canvas, "alice", 2_100)
            .unwrap();
        assert_eq!(store.blueprint("bp-1").unwrap().normalized_digest(), before);
        assert_eq!(store.blueprint("bp-1").unwrap().draft.nodes[0].layout, "x=1,y=2");

        let long = "x".repeat(MAX_BLUEPRINT_LAYOUT_BYTES + 1);
        assert!(store
            .move_node("bp-1", "core", &long, BlueprintSource::Canvas, "alice", 2_200)
            .is_err());
        assert!(store
            .move_node("bp-1", "core", "a\u{7}b", BlueprintSource::Canvas, "alice", 2_300)
            .is_err());
        assert!(store
            .move_node("bp-1", "ghost", "1,1", BlueprintSource::Canvas, "alice", 2_400)
            .is_err());
        // 被拒的移动不改变草稿，也不进撤销栈（add_node + lock_node + move = 3）
        assert_eq!(store.blueprint("bp-1").unwrap().draft.nodes[0].layout, "x=1,y=2");
        assert_eq!(store.blueprint("bp-1").unwrap().undo_stack.len(), 3);
    }

    // —— 拓扑验证 ——

    #[test]
    fn requires_resolution_reports_missing_ambiguous_unique_explicit_and_self_satisfied() {
        let mut world = three_component_world();
        world.controlled("selfish", "1.0.0", "sha256:selfish", &["self.x@1"], &["self.x@1"]);

        // 唯一匹配 → 隐式边，依赖方在后
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut store, "bp-1", "app", "1.0.0", &world, "alice", 2_000);
        add_locked(&mut store, "bp-1", "core", "1.0.0", &world, "alice", 2_010);
        let report = store.validation_report("bp-1").unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.order, vec!["core@1.0.0", "app@1.0.0"]);
        assert_eq!(report.resolutions.len(), 1);
        assert_eq!(report.resolutions[0].node_id, "app");
        assert_eq!(report.resolutions[0].interface, BUS);
        assert_eq!(report.resolutions[0].provider_node_id, "core");
        assert_eq!(report.resolutions[0].how, ResolutionHow::Unique);
        assert_eq!(resolved_edges_of(&report), vec![edge("app", "core", BUS)]);

        // 缺失
        let mut missing = BlueprintStore::default();
        create_bp(&mut missing, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut missing, "bp-1", "app", "1.0.0", &world, "alice", 2_000);
        let report = missing.validation_report("bp-1").unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_MISSING);
        assert_eq!(report.missing.len(), 1);
        assert!(
            report.missing[0].contains("app") && report.missing[0].contains(BUS),
            "{report:?}"
        );
        assert!(report.order.is_empty());

        // 多候选未显式选定 → ambiguous 并列出候选
        let mut ambiguous = BlueprintStore::default();
        create_bp(&mut ambiguous, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut ambiguous, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        let report = ambiguous.validation_report("bp-1").unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_AMBIGUOUS);
        assert_eq!(report.ambiguous.len(), 1);
        assert!(
            report.ambiguous[0].contains("core") && report.ambiguous[0].contains("core2"),
            "{report:?}"
        );

        // 显式选定 → 采用该提供者
        ambiguous
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        let report = ambiguous.validation_report("bp-1").unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.resolutions.len(), 1);
        assert_eq!(report.resolutions[0].provider_node_id, "core2");
        assert_eq!(report.resolutions[0].how, ResolutionHow::Explicit);
        // 依赖优先；其余按节点键字节序（app@ < core2@ < core@）逐轮挑出无出边的节点
        assert_eq!(report.order, vec!["core2@1.0.0", "app@1.0.0", "core@1.0.0"]);

        // 节点自身 provides 满足自身 requires：不成边、不报缺失
        let mut selfish = BlueprintStore::default();
        create_bp(&mut selfish, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut selfish, "bp-1", "selfish", "1.0.0", &world, "alice", 2_000);
        let report = selfish.validation_report("bp-1").unwrap();
        assert!(report.ok, "{report:?}");
        assert!(report.resolutions.is_empty());
        assert!(resolved_edges_of(&report).is_empty());
        assert_eq!(report.order, vec!["selfish@1.0.0"]);
    }

    #[test]
    fn conflicts_block_validation() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();

        // 边指向非提供者 / 接口不在 from 的 requires 里
        let mut conflict = store.clone();
        conflict
            .disconnect("bp-1", &edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_105)
            .unwrap();
        conflict
            .connect("bp-1", edge("app", "core2", UI), BlueprintSource::Cli, "alice", 2_110)
            .unwrap();
        let report = conflict.validation_report("bp-1").unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_CONFLICT);
        assert!(
            report
                .conflicts
                .iter()
                .any(|c| c.contains("core2") && c.contains(UI)),
            "{report:?}"
        );

        let mut not_required = store.clone();
        not_required
            .connect("bp-1", edge("core", "app", UI), BlueprintSource::Cli, "alice", 2_120)
            .unwrap();
        let report = not_required.validation_report("bp-1").unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_CONFLICT);
        assert!(report.conflicts.iter().any(|c| c.contains(UI)), "{report:?}");

        // 重复边 / 未知端点 / 非法接口：编辑时即拒
        assert!(store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_130)
            .is_err());
        assert!(store
            .connect("bp-1", edge("ghost", "core2", BUS), BlueprintSource::Cli, "alice", 2_140)
            .is_err());
        assert!(store
            .connect("bp-1", edge("app", "core2", "core.bus"), BlueprintSource::Cli, "alice", 2_150)
            .is_err());
        assert!(store
            .disconnect("bp-1", &edge("app", "core", BUS), BlueprintSource::Cli, "alice", 2_160)
            .is_err());

        // 同一构件出现在多个节点
        let mut duplicate = store.clone();
        duplicate
            .add_node(
                "bp-1",
                node_as("core-again", "core", "1.0.0", ""),
                BlueprintSource::Cli,
                "alice",
                2_200,
            )
            .unwrap();
        duplicate
            .lock_node(
                "bp-1",
                "core-again",
                lock_from_market(&world.market, "core", "1.0.0", "alice", 2_200).unwrap(),
                BlueprintSource::Cli,
                "alice",
                2_200,
            )
            .unwrap();
        let report = duplicate.validation_report("bp-1").unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_CONFLICT);
        assert!(
            report
                .conflicts
                .iter()
                .any(|c| c.contains("core") && c.contains("core-again")),
            "{report:?}"
        );

        // 校验函数本身对悬空端点与重复边同样 fail-closed
        let mut content = store.blueprint("bp-1").unwrap().draft.clone();
        content.edges.push(edge("app", "ghost", BUS));
        content.edges.push(edge("app", "core2", BUS));
        let report = validate_content(SPACE, &content);
        assert!(!report.ok);
        assert!(report.conflicts.iter().any(|c| c.contains("ghost")), "{report:?}");
        assert!(report.conflicts.len() >= 2, "{report:?}");
    }

    #[test]
    fn cycles_including_self_loops_are_rejected_with_cycle_label() {
        // app 需要 BUS，core 需要 UI：互为依赖
        let mut world = World::new();
        world.controlled("core", "1.0.0", "sha256:core", &[BUS], &[UI]);
        world.controlled("app", "1.0.0", "sha256:app", &[UI], &[BUS]);
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut store, "bp-1", "app", "1.0.0", &world, "alice", 2_000);
        add_locked(&mut store, "bp-1", "core", "1.0.0", &world, "alice", 2_010);

        let draft_before = store.blueprint("bp-1").unwrap().draft.clone();
        let report = store.validate("bp-1", "alice", 2_100).unwrap();
        assert!(!report.ok);
        assert!(report.cycle);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_CYCLE);
        assert!(report.order.is_empty());
        assert!(store.blueprint("bp-1").unwrap().validated.is_none(), "失败不盖戳");
        assert_eq!(store.blueprint("bp-1").unwrap().draft, draft_before, "失败不改变草稿");

        // 自环：显式连自己提供的接口（自己也在 requires 里）
        let mut selfish = World::new();
        selfish.controlled("selfish", "1.0.0", "sha256:selfish", &["self.x@1"], &["self.x@1"]);
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut store, "bp-1", "selfish", "1.0.0", &selfish, "alice", 2_000);
        store
            .connect(
                "bp-1",
                edge("selfish", "selfish", "self.x@1"),
                BlueprintSource::Cli,
                "alice",
                2_100,
            )
            .unwrap();
        let report = store.validate("bp-1", "alice", 2_200).unwrap();
        assert!(!report.ok);
        assert!(report.cycle);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_CYCLE);
    }

    #[test]
    fn unlocked_nodes_block_validation_by_name_and_empty_blueprints_are_rejected() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        let report = store.validate("bp-1", "alice", 2_000).unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_MISSING);

        store
            .add_node("bp-1", node("app", "1.0.0", ""), BlueprintSource::Cli, "alice", 2_010)
            .unwrap();
        store
            .add_node("bp-1", node("core", "1.0.0", ""), BlueprintSource::Cli, "alice", 2_020)
            .unwrap();
        store
            .lock_node(
                "bp-1",
                "core",
                lock_from_market(&world.market, "core", "1.0.0", "alice", 2_030).unwrap(),
                BlueprintSource::Cli,
                "alice",
                2_030,
            )
            .unwrap();
        let report = store.validate("bp-1", "alice", 2_040).unwrap();
        assert!(!report.ok);
        assert_eq!(report.label(), AUDIT_LABEL_BLUEPRINT_UNLOCKED);
        assert_eq!(report.unlocked, vec!["app"]);
        assert!(store.blueprint("bp-1").unwrap().validated.is_none());

        // 锁的构件 / 版本须与节点一致
        let wrong = lock_from_market(&world.market, "core2", "1.0.0", "alice", 2_050).unwrap();
        assert!(store
            .lock_node("bp-1", "app", wrong, BlueprintSource::Cli, "alice", 2_050)
            .is_err());
        let mut bad_iface = lock_from_market(&world.market, "app", "1.0.0", "alice", 2_050).unwrap();
        bad_iface.interfaces.requires = vec!["core.bus".into()];
        assert!(store
            .lock_node("bp-1", "app", bad_iface, BlueprintSource::Cli, "alice", 2_050)
            .is_err());
        let mut blank_digest = lock_from_market(&world.market, "app", "1.0.0", "alice", 2_050).unwrap();
        blank_digest.artifact_digest = String::new();
        assert!(store
            .lock_node("bp-1", "app", blank_digest, BlueprintSource::Cli, "alice", 2_050)
            .is_err());
        // 新增节点不得自带锁：锁定是显式动作
        let mut preset = node("core2", "1.0.0", "");
        preset.lock = Some(lock_from_market(&world.market, "core2", "1.0.0", "alice", 2_050).unwrap());
        assert!(store
            .add_node("bp-1", preset, BlueprintSource::Cli, "alice", 2_050)
            .is_err());
    }

    #[test]
    fn validation_stamp_matches_digests_and_is_cleared_by_every_edit() {
        let world = three_component_world();
        let build = |store: &mut BlueprintStore| {
            create_bp(store, "bp-1", SPACE, BlueprintSource::Cli);
            for id in ["app", "core", "core2"] {
                add_locked(store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
            }
            store
                .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
                .unwrap();
            assert!(store.validate("bp-1", "alice", 2_200).unwrap().ok);
        };

        // 戳绑定两个摘要与顺序；保存不清戳
        let mut store = BlueprintStore::default();
        build(&mut store);
        let report = store.validation_report("bp-1").unwrap();
        let stamp = store
            .blueprint("bp-1")
            .unwrap()
            .validated
            .clone()
            .expect("成功须盖戳");
        assert_eq!(stamp.normalized_digest, report.normalized_digest);
        assert_eq!(stamp.lock_digest, report.lock_digest);
        assert_eq!(stamp.order, report.order);
        assert_eq!(stamp.by, "alice");
        store.save("bp-1", "alice", 2_300).unwrap();
        assert!(store.blueprint("bp-1").unwrap().validated.is_some());

        // 任何编辑都让戳失效，物化随之被拒
        for name in ["move", "disconnect", "connect", "remove", "add", "lock"] {
            let mut s = BlueprintStore::default();
            build(&mut s);
            assert!(s.blueprint("bp-1").unwrap().validated.is_some(), "{name} 之前应有戳");
            match name {
                "move" => s
                    .move_node("bp-1", "core", "1,1", BlueprintSource::Cli, "alice", 3_000)
                    .unwrap(),
                "disconnect" => s
                    .disconnect("bp-1", &edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 3_000)
                    .unwrap(),
                "connect" => s
                    .connect("bp-1", edge("core", "core2", BUS), BlueprintSource::Cli, "alice", 3_000)
                    .unwrap(),
                "remove" => s
                    .remove_node("bp-1", "core", BlueprintSource::Cli, "alice", 3_000)
                    .unwrap(),
                "add" => s
                    .add_node(
                        "bp-1",
                        node_as("core-again", "core", "1.0.0", ""),
                        BlueprintSource::Cli,
                        "alice",
                        3_000,
                    )
                    .unwrap(),
                _ => s
                    .lock_node(
                        "bp-1",
                        "core",
                        lock_from_market(&world.market, "core", "1.0.0", "dave", 3_000).unwrap(),
                        BlueprintSource::Cli,
                        "dave",
                        3_000,
                    )
                    .unwrap(),
            }
            assert!(
                s.blueprint("bp-1").unwrap().validated.is_none(),
                "{name} 之后戳须失效"
            );
            let err = s
                .materialize("bp-1", &world.assets, &world.market, "alice", 3_100)
                .unwrap_err();
            assert!(
                err.starts_with(AUDIT_LABEL_BLUEPRINT_UNVALIDATED),
                "{name}: {err}"
            );
        }
    }

    // —— 保存 / 撤销 / 重开 ——

    #[test]
    fn save_undo_and_reopen_keep_lock_digest_and_record_reopened() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Canvas);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "carol", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Canvas, "carol", 2_100)
            .unwrap();
        assert!(store.validate("bp-1", "carol", 2_200).unwrap().ok);
        let rev1 = store.save("bp-1", "carol", 2_300).unwrap();
        assert_eq!(rev1, 1);
        let first = store.blueprint("bp-1").unwrap().revisions[0].clone();
        assert!(first.validated);
        assert_eq!(
            first.normalized_digest,
            store.blueprint("bp-1").unwrap().normalized_digest()
        );

        // 改动后保存第二版（未验证）
        store
            .remove_node("bp-1", "core2", BlueprintSource::Canvas, "carol", 2_400)
            .unwrap();
        store
            .connect("bp-1", edge("app", "core", BUS), BlueprintSource::Canvas, "carol", 2_410)
            .unwrap();
        let rev2 = store.save("bp-1", "carol", 2_430).unwrap();
        assert_eq!(rev2, 2);
        assert!(!store.blueprint("bp-1").unwrap().revisions[1].validated);

        // 撤销：回到连线之前的草稿（core2 已移除、其连带边也已删除）
        store.undo("bp-1", "carol", 2_500).unwrap();
        let draft = &store.blueprint("bp-1").unwrap().draft;
        assert!(!draft.nodes.iter().any(|n| n.node_id == "core2"));
        assert!(draft.edges.is_empty());
        assert!(store.blueprint("bp-1").unwrap().validated.is_none());

        // 重开第一版：锁摘要与原件一致、撤销栈清空、记 reopened
        store.reopen("bp-1", 1, "carol", 2_600).unwrap();
        let bp = store.blueprint("bp-1").unwrap();
        assert_eq!(bp.draft, first.content);
        assert_eq!(bp.lock_digest(), first.lock_digest);
        assert_eq!(bp.normalized_digest(), first.normalized_digest);
        assert!(bp.undo_stack.is_empty());
        assert!(bp
            .history
            .iter()
            .any(|e| e.action == "reopened" && e.at_ms == 2_600));
        // 撤销栈空后拒绝；不存在的修订拒绝
        assert!(store.undo("bp-1", "carol", 2_700).is_err());
        assert!(store.reopen("bp-1", 99, "carol", 2_710).is_err());
        assert!(store.reopen("bp-1", 0, "carol", 2_720).is_err());
    }

    #[test]
    fn undo_stack_is_capped_and_drops_the_oldest_entry_with_an_event() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Canvas);
        add_locked(&mut store, "bp-1", "core", "1.0.0", &world, "carol", 2_000);
        // add_node + lock_node 已压 2 条；再移动 MAX+5 次
        for at in 0..(MAX_BLUEPRINT_UNDO as u64 + 5) {
            store
                .move_node(
                    "bp-1",
                    "core",
                    &format!("{at},0"),
                    BlueprintSource::Canvas,
                    "carol",
                    3_000 + at,
                )
                .unwrap();
        }
        let bp = store.blueprint("bp-1").unwrap();
        assert_eq!(bp.undo_stack.len(), MAX_BLUEPRINT_UNDO);
        let dropped = (MAX_BLUEPRINT_UNDO + 2 + 5) - MAX_BLUEPRINT_UNDO;
        assert_eq!(
            bp.history.iter().filter(|e| e.action == "undo-dropped").count(),
            dropped
        );
        // 最旧的几条已被丢弃：撤销到栈底也回不到最早的 layout
        for _ in 0..MAX_BLUEPRINT_UNDO {
            store.undo("bp-1", "carol", 4_000).unwrap();
        }
        assert_eq!(store.blueprint("bp-1").unwrap().draft.nodes[0].layout, "4,0");
        assert!(store.undo("bp-1", "carol", 4_100).is_err());
    }

    // —— 按锁物化 ——

    #[test]
    fn materialize_follows_the_locked_order_and_leaves_market_and_assets_untouched() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        let report = store.validate("bp-1", "alice", 2_200).unwrap();
        assert!(report.ok, "{report:?}");
        // lock_order 按节点键字节序（app@ < core2@ < core@）逐轮挑出无出边的节点：
        // core2 先（app 显式依赖它），随后 app，最后未被依赖的 core
        assert_eq!(report.order, vec!["core2@1.0.0", "app@1.0.0", "core@1.0.0"]);

        let market_before = serde_json::to_vec(&world.market).unwrap();
        let assets_before = serde_json::to_vec(&world.assets).unwrap();
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_300)
            .unwrap();
        assert_eq!(record.order, report.order);
        assert_eq!(record.plan.component_asset_ids, vec!["core2", "app", "core"]);
        assert_eq!(record.plan.space_id, SPACE);
        assert_eq!(record.plan.app_id, "app-1");
        assert_eq!(record.manifest.resolved_assets.len(), 3);
        assert_eq!(record.manifest.space_id, SPACE);
        assert_eq!(record.normalized_digest, report.normalized_digest);
        assert_eq!(record.lock_digest, report.lock_digest);
        let nodes: Vec<(&str, &str)> = record
            .nodes
            .iter()
            .map(|n| (n.node_id.as_str(), n.artifact_digest.as_str()))
            .collect();
        assert_eq!(
            nodes,
            vec![("core2", "sha256:core2"), ("app", "sha256:app"), ("core", "sha256:core")]
        );
        assert!(record.nodes.iter().all(|n| n.grant_id.is_none()));

        // 不写使用记录、不改市场 / 资产目录
        assert!(world.market.usages.is_empty());
        assert_eq!(serde_json::to_vec(&world.market).unwrap(), market_before);
        assert_eq!(serde_json::to_vec(&world.assets).unwrap(), assets_before);

        let index = store
            .append_materialization("bp-1", record.clone(), "alice", 2_300)
            .unwrap();
        assert_eq!(index, 0);
        assert_eq!(store.blueprint("bp-1").unwrap().materializations, vec![record]);
        assert!(store
            .blueprint("bp-1")
            .unwrap()
            .history
            .iter()
            .any(|e| e.action == "materialized"));
    }

    #[test]
    fn materialize_rejects_stale_locks_revocations_and_unvalidated_drafts() {
        let mut world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();

        // 无验证戳
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_200)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_UNVALIDATED), "{err}");
        assert!(store.validate("bp-1", "alice", 2_210).unwrap().ok);

        // 锁已陈旧：点名两个摘要
        let mut tampered = lock_from_market(&world.market, "core", "1.0.0", "alice", 2_300).unwrap();
        tampered.artifact_digest = "sha256:tampered".into();
        store
            .lock_node("bp-1", "core", tampered, BlueprintSource::Cli, "alice", 2_300)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_310).unwrap().ok);
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_320)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_STALE_LOCK), "{err}");
        assert!(err.contains("sha256:tampered") && err.contains("sha256:core"), "{err}");

        // 锁定后撤回
        let mut revoked = BlueprintStore::default();
        create_bp(&mut revoked, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut revoked, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        revoked
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        assert!(revoked.validate("bp-1", "alice", 2_200).unwrap().ok);
        world
            .market
            .revoke_version("app", "1.0.0", "质量回退", "alice", 2_400)
            .unwrap();
        let err = revoked
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_500)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_REVOKED), "{err}");
        assert!(err.contains("app@1.0.0"), "{err}");
    }

    /// F-4：许可证也在锁内复核——10.1 允许对受控版本再次补录三项，市场当前许可证与锁里的
    /// 许可证不一致时物化必须按 `stale-lock` 拒绝并点名两个许可证 ID；重新锁定后物化通过。
    #[test]
    fn materialize_rejects_a_lock_whose_license_was_supplemented_after_locking() {
        let mut world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_200).unwrap().ok);
        // 锁里的许可证是登记补录时的那一份（L1）
        let locked = store.blueprint("bp-1").unwrap().draft.nodes[0].lock.clone().unwrap();
        assert_eq!(locked.license.license_id, "lic-apache-2");

        // 市场把 core 的许可证改成 L2（受控版本仍可补录三项）
        let l2 = LicenseRef { license_id: "lic-mit".into(), text_ref: "licenses/mit.txt".into() };
        world
            .market
            .supplement_version(
                &world.fx.builds,
                "core",
                "1.0.0",
                l2,
                source(),
                quality_of("bld-core-1.0.0"),
                "alice",
                2_300,
            )
            .unwrap();

        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_400)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_STALE_LOCK), "{err}");
        assert!(err.contains("core@1.0.0"), "{err}");
        assert!(err.contains("lic-apache-2") && err.contains("lic-mit"), "{err}");
        assert!(err.contains("须重新锁定"), "{err}");

        // 重新锁定（锁里换成 L2）→ 重新验证 → 物化通过
        let relocked = lock_from_market(&world.market, "core", "1.0.0", "alice", 2_500).unwrap();
        assert_eq!(relocked.license.license_id, "lic-mit");
        store
            .lock_node("bp-1", "core", relocked, BlueprintSource::Cli, "alice", 2_500)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_510).unwrap().ok);
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_520)
            .unwrap();
        assert_eq!(record.order.len(), 3);
    }

    /// F-5：物化记录的 `rev` 只在草稿两个摘要与最近一条修订一致时取该修订号，否则记 0。
    #[test]
    fn materialization_rev_names_a_revision_only_when_the_draft_still_matches_it() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_200).unwrap().ok);
        assert_eq!(store.save("bp-1", "alice", 2_250).unwrap(), 1);

        // 保存后不编辑：物化内容就是修订 1
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_300)
            .unwrap();
        assert_eq!(record.rev, 1);

        // 保存后编辑草稿（删一个节点）→ 重新验证 → 物化：摘要已变，修订号记 0
        store
            .remove_node("bp-1", "core", BlueprintSource::Cli, "alice", 2_400)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_410).unwrap().ok);
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_420)
            .unwrap();
        assert_eq!(record.rev, 0);

        // 重开修订 1（清验证戳）→ 重验 → 物化：内容回到修订 1
        store.reopen("bp-1", 1, "alice", 2_500).unwrap();
        assert!(store.validate("bp-1", "alice", 2_510).unwrap().ok);
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_520)
            .unwrap();
        assert_eq!(record.rev, 1);
    }

    #[test]
    fn cross_space_materialization_needs_a_valid_grant() {
        let mut world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-x", OTHER, BlueprintSource::Cli);
        add_locked(&mut store, "bp-x", "core", "1.0.0", &world, "carol", 2_000);
        assert!(store.validate("bp-x", "carol", 2_100).unwrap().ok);

        let err = store
            .materialize("bp-x", &world.assets, &world.market, "carol", 2_200)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT), "{err}");
        assert!(err.contains("core@1.0.0") && err.contains(OTHER), "{err}");

        world
            .market
            .register_grant(grant("g-1", OTHER, "core", "1.0.0", 9_000))
            .unwrap();
        let record = store
            .materialize("bp-x", &world.assets, &world.market, "carol", 2_300)
            .unwrap();
        assert_eq!(record.nodes[0].grant_id.as_deref(), Some("g-1"));
        assert_eq!(record.plan.space_id, OTHER);

        let err = store
            .materialize("bp-x", &world.assets, &world.market, "carol", 9_001)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.contains("g-1"), "{err}");
    }

    #[test]
    fn locked_dependency_grants_are_judged_by_the_helper_shared_with_promotion() {
        let mut world = World::new();
        world.register(
            "ds-1",
            "1.0.0",
            "sha256:ds1",
            &[],
            &[],
            Vec::new(),
            SPACE,
            ComponentCategory::Dataset,
            5_000,
        );
        world.promote("ds-1", "1.0.0");
        world
            .market
            .register_grant(grant("g-ds", SPACE, "ds-1", "1.0.0", 9_000))
            .unwrap();
        let dep = |grant_id: &str| DependencyRef {
            category: ComponentCategory::Dataset,
            component_id: "ds-1".into(),
            version: "1.0.0".into(),
            grant_id: Some(grant_id.into()),
        };
        world.register(
            "app2",
            "1.0.0",
            "sha256:app2",
            &["app2.out@1"],
            &[],
            vec![dep("g-ds")],
            SPACE,
            ComponentCategory::Business,
            5_000,
        );
        world.promote("app2", "1.0.0");
        // 同一依赖指向不存在的授权：晋升与物化给出同一条拒绝
        world.register(
            "app3",
            "1.0.0",
            "sha256:app3",
            &["app3.out@1"],
            &[],
            vec![dep("g-ghost")],
            SPACE,
            ComponentCategory::Business,
            5_000,
        );
        let promote_err = world
            .market
            .promote_version(
                &world.fx.builds,
                &world.fx.designs,
                &world.fx.reqs,
                "app3",
                "1.0.0",
                "alice",
                6_500,
            )
            .unwrap_err();
        assert!(promote_err.contains("引用的授权 g-ghost 不存在"), "{promote_err}");

        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        add_locked(&mut store, "bp-1", "app2", "1.0.0", &world, "alice", 2_000);
        assert!(store.validate("bp-1", "alice", 2_100).unwrap().ok);
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 7_000)
            .unwrap();
        assert_eq!(record.nodes[0].component_id, "app2");
        // 授权过期：物化拒绝并点名依赖与授权
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 9_001)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_GRANT_EXPIRED), "{err}");
        assert!(err.contains("ds-1@1.0.0") && err.contains("g-ds"), "{err}");

        // 锁里指向不存在的授权：与共享助手的判定逐字一致
        let mut ghost = lock_from_market(&world.market, "app2", "1.0.0", "alice", 2_200).unwrap();
        ghost.dependencies[0].grant_id = Some("g-ghost".into());
        store
            .lock_node("bp-1", "app2", ghost, BlueprintSource::Cli, "alice", 2_200)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_210).unwrap().ok);
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_300)
            .unwrap_err();
        let shared = world
            .market
            .check_dependency_grant("app2@1.0.0", ORG, SPACE, "ds-1", "1.0.0", "g-ghost", 2_300, "物化")
            .unwrap_err();
        assert_eq!(err, shared);

        // 锁里的依赖摘要与市场版本不一致：锁已陈旧
        let mut stale = lock_from_market(&world.market, "app2", "1.0.0", "alice", 2_400).unwrap();
        stale.dependencies[0].artifact_digest = "sha256:old-ds".into();
        store
            .lock_node("bp-1", "app2", stale, BlueprintSource::Cli, "alice", 2_400)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_410).unwrap().ok);
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_420)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_STALE_LOCK), "{err}");
        assert!(err.contains("sha256:old-ds") && err.contains("sha256:ds1"), "{err}");
    }

    #[test]
    fn blueprint_nodes_only_accept_market_versions_not_legacy_assets() {
        let mut world = World::new();
        world.covered("sha256:legacy", "legacy-1");
        world
            .assets
            .register(asset_record("legacy-1", "1.0.0", SPACE))
            .unwrap();
        world
            .market
            .supplement_legacy(
                &world.fx.builds,
                &world.assets,
                legacy_supplement("legacy-1", "sha256:legacy", "bld-legacy-1"),
            )
            .unwrap();
        world
            .market
            .promote_legacy_asset(
                &mut world.assets,
                &world.fx.builds,
                &world.fx.designs,
                &world.fx.reqs,
                "legacy-1",
                "alice",
                6_500,
            )
            .unwrap();

        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        store
            .add_node("bp-1", node("legacy-1", "1.0.0", ""), BlueprintSource::Cli, "alice", 2_000)
            .unwrap();
        let lock = NodeLock {
            component_id: "legacy-1".into(),
            version: "1.0.0".into(),
            artifact_digest: "sha256:legacy".into(),
            organization: ORG.into(),
            owner_space_id: SPACE.into(),
            category: ComponentCategory::Business,
            interfaces: DslInterfaces::default(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            properties: Vec::new(),
            dependencies: Vec::new(),
            license: license(),
            locked_by: "alice".into(),
            locked_at_ms: 2_000,
        };
        store
            .lock_node("bp-1", "legacy-1", lock, BlueprintSource::Cli, "alice", 2_000)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_100).unwrap().ok);
        let err = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_200)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_VERSION), "{err}");
        assert!(err.contains("legacy-1") && err.contains("纯遗留"), "{err}");
        // 市场没有版本可锁
        assert!(lock_from_market(&world.market, "legacy-1", "1.0.0", "alice", 2_300).is_err());
    }

    #[test]
    fn lock_from_market_enforces_controlled_executable_versions() {
        let mut world = World::new();
        world.register(
            "draft-1",
            "1.0.0",
            "sha256:draft",
            &["draft.out@1"],
            &[],
            Vec::new(),
            SPACE,
            ComponentCategory::Business,
            5_000,
        );
        world.register(
            "ds-1",
            "1.0.0",
            "sha256:ds1",
            &[],
            &[],
            Vec::new(),
            SPACE,
            ComponentCategory::Dataset,
            5_000,
        );
        world.promote("ds-1", "1.0.0");
        assert!(lock_from_market(&world.market, "draft-1", "1.0.0", "alice", 2_000)
            .unwrap_err()
            .starts_with(AUDIT_LABEL_MARKET_UNVERIFIED));
        assert!(lock_from_market(&world.market, "ds-1", "1.0.0", "alice", 2_000)
            .unwrap_err()
            .starts_with(AUDIT_LABEL_MARKET_NON_EXECUTABLE));
        assert!(lock_from_market(&world.market, "ghost", "1.0.0", "alice", 2_000).is_err());
        world.promote("draft-1", "1.0.0");
        let lock = lock_from_market(&world.market, "draft-1", "1.0.0", "alice", 2_000).unwrap();
        assert_eq!(lock.owner_space_id, SPACE);
        assert_eq!(lock.license, license());
        world
            .market
            .revoke_version("draft-1", "1.0.0", "回退", "alice", 2_100)
            .unwrap();
        assert!(lock_from_market(&world.market, "draft-1", "1.0.0", "alice", 2_200)
            .unwrap_err()
            .starts_with(AUDIT_LABEL_MARKET_REVOKED));
    }

    // —— 回退不改变输入资产 ——

    #[test]
    fn undo_reopen_and_every_blueprint_operation_leave_market_and_assets_byte_identical() {
        let world = three_component_world();
        let market_before = serde_json::to_vec(&world.market).unwrap();
        let assets_before = serde_json::to_vec(&world.assets).unwrap();

        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Canvas);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "carol", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Canvas, "carol", 2_100)
            .unwrap();
        assert!(store.validate("bp-1", "carol", 2_200).unwrap().ok);
        store.save("bp-1", "carol", 2_300).unwrap();
        store
            .move_node("bp-1", "app", "1,1", BlueprintSource::Canvas, "carol", 2_400)
            .unwrap();
        store.undo("bp-1", "carol", 2_500).unwrap();
        store
            .remove_node("bp-1", "core", BlueprintSource::Canvas, "carol", 2_600)
            .unwrap();
        store.save("bp-1", "carol", 2_700).unwrap();
        store.reopen("bp-1", 1, "carol", 2_800).unwrap();
        assert!(store.validate("bp-1", "carol", 2_900).unwrap().ok);
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "carol", 3_000)
            .unwrap();
        store
            .append_materialization("bp-1", record, "carol", 3_000)
            .unwrap();
        // 重开已清空撤销栈：没有可撤销的草稿
        assert!(store.undo("bp-1", "carol", 3_100).is_err());

        assert_eq!(serde_json::to_vec(&world.market).unwrap(), market_before);
        assert_eq!(serde_json::to_vec(&world.assets).unwrap(), assets_before);
        assert!(world.market.usages.is_empty());
    }

    // —— 比较 ——

    #[test]
    fn diff_reports_digest_node_and_edge_changes() {
        let mut world = three_component_world();
        world.controlled("app", "2.0.0", "sha256:app-v2", &[UI], &[BUS]);
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        store.save("bp-1", "alice", 2_200).unwrap();

        // 改版本、删节点、加节点、换边
        store
            .remove_node("bp-1", "core", BlueprintSource::Cli, "alice", 2_300)
            .unwrap();
        store
            .remove_node("bp-1", "app", BlueprintSource::Cli, "alice", 2_310)
            .unwrap();
        store
            .add_node("bp-1", node("app", "2.0.0", ""), BlueprintSource::Cli, "alice", 2_320)
            .unwrap();
        store
            .lock_node(
                "bp-1",
                "app",
                lock_from_market(&world.market, "app", "2.0.0", "alice", 2_330).unwrap(),
                BlueprintSource::Cli,
                "alice",
                2_330,
            )
            .unwrap();
        store
            .add_node(
                "bp-1",
                node_as("extra", "core", "1.0.0", ""),
                BlueprintSource::Cli,
                "alice",
                2_340,
            )
            .unwrap();
        store
            .lock_node(
                "bp-1",
                "extra",
                lock_from_market(&world.market, "core", "1.0.0", "alice", 2_350).unwrap(),
                BlueprintSource::Cli,
                "alice",
                2_350,
            )
            .unwrap();
        store.save("bp-1", "alice", 2_400).unwrap();

        let same = store.diff("bp-1", 1, 1).unwrap();
        assert!(same.normalized_identical && same.lock_identical);
        assert!(same.added_nodes.is_empty() && same.removed_nodes.is_empty());
        assert!(same.changed_nodes.is_empty());

        let diff = store.diff("bp-1", 1, 2).unwrap();
        assert!(!diff.normalized_identical);
        assert_eq!(diff.added_nodes, vec!["extra"]);
        assert_eq!(diff.removed_nodes, vec!["core"]);
        assert_eq!(diff.changed_nodes.len(), 1);
        assert_eq!(diff.changed_nodes[0].node_id, "app");
        assert_eq!(diff.changed_nodes[0].from.version, "1.0.0");
        assert_eq!(diff.changed_nodes[0].to.version, "2.0.0");
        assert_eq!(diff.changed_nodes[0].from.artifact_digest, "sha256:app");
        assert_eq!(diff.changed_nodes[0].to.artifact_digest, "sha256:app-v2");
        assert_eq!(diff.removed_edges, vec![edge("app", "core2", BUS)]);

        // rev = 0 表示当前草稿；layout 不进摘要
        store
            .move_node("bp-1", "app", "9,9", BlueprintSource::Cli, "alice", 2_500)
            .unwrap();
        let to_draft = store.diff("bp-1", 2, 0).unwrap();
        assert!(to_draft.normalized_identical, "layout 不进摘要");
        assert!(store.diff("bp-1", 1, 9).is_err());
    }

    #[test]
    fn compare_materialization_lists_running_input_differences() {
        let world = three_component_world();
        let mut store = BlueprintStore::default();
        create_bp(&mut store, "bp-1", SPACE, BlueprintSource::Cli);
        for id in ["app", "core", "core2"] {
            add_locked(&mut store, "bp-1", id, "1.0.0", &world, "alice", 2_000);
        }
        store
            .connect("bp-1", edge("app", "core2", BUS), BlueprintSource::Cli, "alice", 2_100)
            .unwrap();
        assert!(store.validate("bp-1", "alice", 2_200).unwrap().ok);
        store.save("bp-1", "alice", 2_250).unwrap();
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 2_300)
            .unwrap();
        store
            .append_materialization("bp-1", record, "alice", 2_300)
            .unwrap();

        let same = store.compare_materialization("bp-1", None, 0).unwrap();
        assert!(same.identical, "{same:?}");
        assert!(same.blueprint_digest_match && same.lock_digest_match && same.order_match);
        assert_eq!(same.nodes.len(), 3);
        assert!(same.nodes.iter().all(|n| n.matches));
        let by_rev = store.compare_materialization("bp-1", Some(1), 0).unwrap();
        assert!(by_rev.identical);

        // 运行输入与改动后的草稿逐项列出差异
        store
            .remove_node("bp-1", "core", BlueprintSource::Cli, "alice", 2_400)
            .unwrap();
        let changed = store.compare_materialization("bp-1", None, 0).unwrap();
        assert!(!changed.identical);
        assert!(!changed.blueprint_digest_match && !changed.lock_digest_match && !changed.order_match);
        let core = changed.nodes.iter().find(|n| n.node_id == "core").unwrap();
        assert!(!core.matches);
        assert_eq!(core.expected.artifact_digest, "sha256:core");
        assert!(core.actual.is_none());
        assert!(store.compare_materialization("bp-1", None, 7).is_err());
    }

    // —— 候选推荐与经确认生成蓝图 ——

    fn recommendation_world() -> World {
        let mut world = World::new();
        world.register(
            "app",
            "1.0.0",
            "sha256:app1",
            &[UI],
            &[BUS],
            Vec::new(),
            SPACE,
            ComponentCategory::Business,
            5_000,
        );
        world.promote("app", "1.0.0");
        world.register(
            "app",
            "2.0.0",
            "sha256:app2",
            &[UI],
            &[BUS],
            Vec::new(),
            SPACE,
            ComponentCategory::Business,
            6_000,
        );
        world.promote("app", "2.0.0");
        world.controlled("core", "1.0.0", "sha256:core", &[BUS], &[]);
        // 另一空间的受控版本（直接入库：推荐只看市场版本）
        let mut far = bp_version(
            "far",
            "1.0.0",
            "sha256:far",
            &[BUS],
            &[],
            Vec::new(),
            OTHER,
            ComponentCategory::Business,
            5_000,
        );
        far.status = VersionStatus::Controlled;
        far.license = Some(license());
        world.market.versions.insert(version_key("far", "1.0.0"), far);
        // 数据集（不可执行）与草稿态版本不进入候选
        world.register(
            "ds-1",
            "1.0.0",
            "sha256:ds1",
            &[BUS],
            &[],
            Vec::new(),
            SPACE,
            ComponentCategory::Dataset,
            5_000,
        );
        world.promote("ds-1", "1.0.0");
        world.register(
            "draft-1",
            "1.0.0",
            "sha256:draft",
            &[UI],
            &[],
            Vec::new(),
            SPACE,
            ComponentCategory::Business,
            5_000,
        );
        // 另一组织的受控版本（直接入库的夹具记录）
        let mut foreign = bp_version(
            "ext",
            "1.0.0",
            "sha256:ext",
            &[UI],
            &[],
            Vec::new(),
            "beta-space",
            ComponentCategory::Business,
            5_000,
        );
        foreign.organization = "beta".into();
        foreign.status = VersionStatus::Controlled;
        world.market.versions.insert(version_key("ext", "1.0.0"), foreign);
        world
    }

    #[test]
    fn recommendation_is_deterministic_and_explains_coverage_alternatives_and_tradeoffs() {
        let world = recommendation_world();
        let visible: BTreeSet<String> = [SPACE.to_string(), OTHER.to_string()].into_iter().collect();
        let required = vec![UI.to_string(), BUS.to_string()];
        let proposal = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "做一个带界面的采集应用",
            &required,
            Some(&visible),
            "alice",
            7_000,
        )
        .unwrap();

        // 覆盖数降序 → 缺接口数升序 → 需跨空间授权者靠后 → 构件 ID 字典序
        let picked: Vec<(&str, &str)> = proposal
            .candidates
            .iter()
            .map(|c| (c.component_id.as_str(), c.version.as_str()))
            .collect();
        assert_eq!(picked, vec![("app", "2.0.0"), ("core", "1.0.0"), ("far", "1.0.0")]);
        assert!(proposal.uncovered.is_empty());
        assert!(proposal.rule.contains("覆盖必需接口数降序"));
        assert_eq!(proposal.intent, "做一个带界面的采集应用");

        let app = &proposal.candidates[0];
        assert_eq!(app.covered, vec![UI]);
        assert_eq!(app.missing, vec![BUS]);
        assert!(!app.needs_grant);
        assert_eq!(app.artifact_digest, "sha256:app2");
        // 同构件的另一受控版本作为替代并给出未选原因
        assert!(
            app.alternatives.iter().any(|a| a.component_id == "app"
                && a.version == "1.0.0"
                && a.reason.contains("同构件")),
            "{app:?}"
        );
        // 提供同样接口的其它构件：数据集不可执行、草稿未受控
        assert!(
            app.alternatives
                .iter()
                .any(|a| a.component_id == "ds-1" && a.reason.contains("不可执行")),
            "{app:?}"
        );
        assert!(
            app.alternatives
                .iter()
                .any(|a| a.component_id == "draft-1" && a.reason.contains("受控")),
            "{app:?}"
        );
        assert!(
            !app.alternatives.iter().any(|a| a.component_id == "ext"),
            "跨组织版本不得出现在替代里"
        );
        assert!(app.tradeoffs.iter().all(|t| t.validate().is_ok()));
        assert!(app.tradeoffs[0].cost.contains(BUS));
        assert!(proposal.candidates[2].needs_grant);

        // 确定性：换人、换时刻，同一内容得同一提案 ID
        let again = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "做一个带界面的采集应用",
            &required,
            Some(&visible),
            "bob",
            9_000,
        )
        .unwrap();
        assert_eq!(again.proposal_id, proposal.proposal_id);
        assert_eq!(again.candidates, proposal.candidates);
        assert!(proposal.proposal_id.starts_with("prop-"));

        // 可见域收窄：属主空间不可见的版本不进候选（也不进替代）
        let own_only: BTreeSet<String> = [SPACE.to_string()].into_iter().collect();
        let narrow = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "做一个带界面的采集应用",
            &required,
            Some(&own_only),
            "alice",
            7_000,
        )
        .unwrap();
        assert!(!narrow.candidates.iter().any(|c| c.component_id == "far"));
        assert!(narrow
            .candidates
            .iter()
            .all(|c| c.alternatives.iter().all(|a| a.component_id != "far")));
        // Admin（None）：本组织全部受控可执行版本
        let admin = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "做一个带界面的采集应用",
            &required,
            None,
            "root",
            7_000,
        )
        .unwrap();
        assert!(admin.candidates.iter().any(|c| c.component_id == "far"));

        // 必需接口本身必须显式给出且合法
        assert!(BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "意图",
            &["app.ui".to_string()],
            Some(&visible),
            "alice",
            7_000
        )
        .is_err());
        assert!(BlueprintStore::recommend(&world.market, ORG, SPACE, "意图", &[], Some(&visible), "alice", 7_000).is_err());
        assert!(BlueprintStore::recommend(&world.market, ORG, SPACE, "", &required, Some(&visible), "alice", 7_000).is_err());
        let too_many: Vec<String> = (0..MAX_BLUEPRINT_REQUIRED_INTERFACES as u64 + 1)
            .map(|i| format!("i{i}@1"))
            .collect();
        assert!(BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "意图",
            &too_many,
            Some(&visible),
            "alice",
            7_000
        )
        .is_err());
    }

    #[test]
    fn creating_a_blueprint_from_a_proposal_needs_confirmation_and_yields_an_editable_draft() {
        let mut world = recommendation_world();
        let visible: BTreeSet<String> = [SPACE.to_string(), OTHER.to_string()].into_iter().collect();
        let mut store = BlueprintStore::default();

        // 未覆盖的必需接口阻断生成
        let partial = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "意图",
            &[UI.to_string(), "ghost.iface@1".to_string()],
            Some(&visible),
            "alice",
            7_000,
        )
        .unwrap();
        assert_eq!(partial.uncovered, vec!["ghost.iface@1"]);
        let partial_id = store.save_proposal(partial).unwrap();
        let err = store
            .create_from_proposal(
                &partial_id,
                ORG,
                SPACE,
                "bp-partial",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_000,
            )
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_MISSING), "{err}");
        assert!(err.contains("ghost.iface@1"), "{err}");
        assert!(store.blueprint("bp-partial").is_err());

        // 提案陈旧：候选版本已撤回
        let proposal = BlueprintStore::recommend(
            &world.market,
            ORG,
            SPACE,
            "意图",
            &[UI.to_string(), BUS.to_string()],
            Some(&visible),
            "alice",
            7_000,
        )
        .unwrap();
        let proposal_id = store.save_proposal(proposal.clone()).unwrap();
        assert_eq!(proposal_id, proposal.proposal_id);
        assert_eq!(
            store.save_proposal(proposal.clone()).unwrap(),
            proposal_id,
            "append-only：重复保存幂等"
        );
        assert_eq!(store.proposals.len(), 2);
        world
            .market
            .revoke_version("app", "2.0.0", "回退", "alice", 7_500)
            .unwrap();
        let err = store
            .create_from_proposal(
                &proposal_id,
                ORG,
                SPACE,
                "bp-1",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_000,
            )
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_BLUEPRINT_STALE_PROPOSAL), "{err}");
        assert!(err.contains("app@2.0.0"), "{err}");
        assert!(store
            .create_from_proposal(
                &proposal_id,
                "beta",
                SPACE,
                "bp-1",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_000,
            )
            .is_err());
        assert!(store
            .create_from_proposal(
                "prop-ghost",
                ORG,
                SPACE,
                "bp-1",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_000,
            )
            .is_err());

        // 恢复受控后：生成未锁定的普通蓝图
        world
            .market
            .versions
            .get_mut(&version_key("app", "2.0.0"))
            .unwrap()
            .status = VersionStatus::Controlled;
        store
            .create_from_proposal(
                &proposal_id,
                ORG,
                SPACE,
                "bp-1",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_100,
            )
            .unwrap();
        let bp = store.blueprint("bp-1").unwrap();
        assert_eq!(bp.provenance.source, BlueprintSource::Recommendation);
        assert_eq!(bp.provenance.proposal_id, proposal_id);
        assert_eq!(bp.provenance.intent, "意图");
        let ids: Vec<&str> = bp.draft.nodes.iter().map(|n| n.node_id.as_str()).collect();
        assert_eq!(ids, vec!["app", "core", "far"]);
        assert!(bp.draft.nodes.iter().all(|n| n.lock.is_none()));
        assert!(bp.draft.edges.is_empty());
        assert!(bp.validated.is_none());
        assert!(store
            .create_from_proposal(
                &proposal_id,
                ORG,
                SPACE,
                "bp-1",
                "app-1",
                LineKind::Component,
                DeployTarget::EdgeArm64,
                &world.market,
                "alice",
                8_200,
            )
            .is_err());

        // 之后就是一份普通的可编辑蓝图：显式选定 + 锁定 + 验证
        store
            .connect("bp-1", edge("app", "core", BUS), BlueprintSource::Canvas, "alice", 8_300)
            .unwrap();
        for (id, ver) in [("app", "2.0.0"), ("core", "1.0.0"), ("far", "1.0.0")] {
            let lock = lock_from_market(&world.market, id, ver, "alice", 8_400).unwrap();
            store
                .lock_node("bp-1", id, lock, BlueprintSource::Canvas, "alice", 8_400)
                .unwrap();
        }
        let report = store.validate("bp-1", "alice", 8_500).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.resolutions.len(), 1);
        assert_eq!(report.resolutions[0].how, ResolutionHow::Explicit);
        assert_eq!(report.resolutions[0].provider_node_id, "core");
    }

    // —— WAL 重放 ——

    fn wal_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_wal(dir: &std::path::Path, ops: &[FactoryWalOp]) {
        let wal = FactoryWal::new(dir.join("factory.state.json"), 1_000);
        let body: String = ops
            .iter()
            .map(|op| format!("{}\n", serde_json::to_string(op).unwrap()))
            .collect();
        std::fs::write(wal.wal_path(), body).unwrap();
    }

    fn apply(blueprint_id: &str, op: BlueprintWalOp, by: &str, at_ms: u64) -> FactoryWalOp {
        FactoryWalOp::BlueprintApply {
            blueprint_id: blueprint_id.into(),
            op,
            by: by.into(),
            at_ms,
        }
    }

    #[test]
    fn wal_replay_restores_blueprint_state_and_skips_rejected_lines() {
        let world = three_component_world();
        let mut live = BlueprintStore::default();
        let mut ops: Vec<FactoryWalOp> = Vec::new();
        let mut run = |store: &mut BlueprintStore, op: BlueprintWalOp, by: &str, at_ms: u64| {
            store.apply_op("bp-w", &op, by, at_ms).unwrap();
            ops.push(apply("bp-w", op, by, at_ms));
        };
        run(
            &mut live,
            BlueprintWalOp::Create {
                organization: ORG.into(),
                space_id: SPACE.into(),
                app_id: "app-1".into(),
                line: LineKind::Component,
                target: DeployTarget::EdgeArm64,
                source: BlueprintSource::Canvas,
            },
            "carol",
            1_000,
        );
        for id in ["app", "core", "core2"] {
            run(
                &mut live,
                BlueprintWalOp::NodeAdd {
                    node: node(id, "1.0.0", ""),
                    source: BlueprintSource::Canvas,
                },
                "carol",
                1_100,
            );
            let lock = lock_from_market(&world.market, id, "1.0.0", "carol", 1_200).unwrap();
            run(
                &mut live,
                BlueprintWalOp::Lock {
                    node_id: id.into(),
                    lock,
                    source: BlueprintSource::Canvas,
                },
                "carol",
                1_200,
            );
        }
        run(
            &mut live,
            BlueprintWalOp::EdgeConnect {
                edge: edge("app", "core2", BUS),
                source: BlueprintSource::Canvas,
            },
            "carol",
            1_300,
        );
        let report = live.validation_report("bp-w").unwrap();
        assert!(report.ok, "{report:?}");
        let stamp = ValidationStamp {
            normalized_digest: report.normalized_digest.clone(),
            lock_digest: report.lock_digest.clone(),
            order: report.order.clone(),
            by: "carol".into(),
            at_ms: 1_400,
        };
        run(&mut live, BlueprintWalOp::Validated { stamp }, "carol", 1_400);
        let record = live
            .materialize("bp-w", &world.assets, &world.market, "carol", 1_500)
            .unwrap();
        run(&mut live, BlueprintWalOp::Materialize { record }, "carol", 1_500);
        run(&mut live, BlueprintWalOp::Save, "carol", 1_600);
        run(
            &mut live,
            BlueprintWalOp::NodeMove {
                node_id: "core".into(),
                layout: "7,7".into(),
                source: BlueprintSource::Canvas,
            },
            "carol",
            1_700,
        );
        run(&mut live, BlueprintWalOp::Undo, "carol", 1_800);
        run(&mut live, BlueprintWalOp::Reopen { rev: 1 }, "carol", 1_900);
        let expected = live.blueprints["bp-w"].clone();

        // 一条指向不存在蓝图的记录：重放时按「拒绝即跳过」处理，不影响其余行
        ops.push(apply(
            "ghost",
            BlueprintWalOp::NodeAdd {
                node: node("core", "1.0.0", ""),
                source: BlueprintSource::Canvas,
            },
            "carol",
            2_000,
        ));

        let dir = wal_dir("blueprint-replay");
        write_wal(&dir, &ops);
        let recovered = FactoryWal::new(dir.join("factory.state.json"), 1_000)
            .load()
            .expect("加载应成功");
        assert_eq!(recovered.blueprints.blueprints.get("bp-w"), Some(&expected));
        assert!(recovered.blueprints.blueprints.get("ghost").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_replay_of_lock_validated_and_materialize_survives_later_revocation_and_expiry() {
        let mut world = three_component_world();
        // 先按原内容建锁、取记录，再撤回市场版本
        let mut live = BlueprintStore::default();
        let mut ops: Vec<FactoryWalOp> = Vec::new();
        let mut run = |store: &mut BlueprintStore, op: BlueprintWalOp, by: &str, at_ms: u64| {
            store.apply_op("bp-w", &op, by, at_ms).unwrap();
            ops.push(apply("bp-w", op, by, at_ms));
        };
        run(
            &mut live,
            BlueprintWalOp::Create {
                organization: ORG.into(),
                space_id: SPACE.into(),
                app_id: "app-1".into(),
                line: LineKind::Component,
                target: DeployTarget::EdgeArm64,
                source: BlueprintSource::Cli,
            },
            "alice",
            1_000,
        );
        for id in ["app", "core"] {
            run(
                &mut live,
                BlueprintWalOp::NodeAdd {
                    node: node(id, "1.0.0", ""),
                    source: BlueprintSource::Cli,
                },
                "alice",
                1_100,
            );
            let lock = lock_from_market(&world.market, id, "1.0.0", "alice", 1_200).unwrap();
            run(
                &mut live,
                BlueprintWalOp::Lock {
                    node_id: id.into(),
                    lock,
                    source: BlueprintSource::Cli,
                },
                "alice",
                1_200,
            );
        }
        let report = live.validation_report("bp-w").unwrap();
        assert!(report.ok, "{report:?}");
        let stamp = ValidationStamp {
            normalized_digest: report.normalized_digest.clone(),
            lock_digest: report.lock_digest.clone(),
            order: report.order.clone(),
            by: "alice".into(),
            at_ms: 1_400,
        };
        run(&mut live, BlueprintWalOp::Validated { stamp }, "alice", 1_400);
        let record = live
            .materialize("bp-w", &world.assets, &world.market, "alice", 1_500)
            .unwrap();
        run(&mut live, BlueprintWalOp::Materialize { record }, "alice", 1_500);
        run(&mut live, BlueprintWalOp::Save, "alice", 1_600);
        let expected = live.blueprints["bp-w"].clone();

        // 快照里市场已是撤回后的状态；重放不得因撤回而失败
        world
            .market
            .revoke_version("app", "1.0.0", "回退", "alice", 9_000)
            .unwrap();
        world
            .market
            .revoke_version("core", "1.0.0", "回退", "alice", 9_000)
            .unwrap();
        let dir = wal_dir("blueprint-revoked");
        let mut base = FactoryStateSnapshot::default();
        base.market = world.market.clone();
        base.assets = world.assets.clone();
        std::fs::write(dir.join("factory.state.json"), serde_json::to_vec(&base).unwrap()).unwrap();
        write_wal(&dir, &ops);
        let recovered = FactoryWal::new(dir.join("factory.state.json"), 1_000)
            .load()
            .expect("加载应成功");
        assert_eq!(recovered.blueprints.blueprints.get("bp-w"), Some(&expected));
        assert!(recovered.blueprints.blueprints["bp-w"].validated.is_some());
        assert_eq!(
            recovered.blueprints.blueprints["bp-w"].materializations.len(),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
