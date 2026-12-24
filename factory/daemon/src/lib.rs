//! factoryd: RongOS 应用层控制面守护进程（P1 生产加固版）
//! - 全入口强制 RBAC 中间件（UDS 用内核给出的对端 uid、HTTP 用 Bearer 令牌定身份 + 穷举式 `required_action`）
//! - `ToolProxy` 强制对端 PID→AID 防伪校验
//! - append-only WAL + 原子快照崩溃恢复（`FactoryWal`）与 `0600` 大小轮转审计日志（`RotatingAuditLog`）
//! - 物理空间目录生命周期管理（0750 权限 + 归档前活体 Agent 检查）

use abi::{AgentSpec, Aid, ExitStatus, MountSpec, Quota};
use crate::auth::{ActorDirectory, TokenStore};
use crate::cred::UdsCaller;
use factory_core::assembler::{assemble, AssemblyResult};
use factory_core::assets::{AssetCatalog, AssetKind, AssetRecord};
use factory_core::audit::{RotatingAuditLog, DEFAULT_AUDIT_MAX_BYTES};
use factory_core::countersign::{CountersignLedger, CountersignRecord};
use factory_core::governance::{
    authorize, Action, ActorRole, GovernanceAudit, AUDIT_LABEL_INDEPENDENT_QA,
    AUDIT_LABEL_REVOKED, AUDIT_LABEL_SELF_OR_FOREIGN,
};
use factory_core::ids::is_safe_id;
use factory_core::lines::{AssemblyError, AssemblyPlan, DeploymentManifest, LineKind};
use factory_core::metrics::{
    compute_efficiency, estimate_pricing_calibrated, read_gateway_space_tokens, EfficiencySnapshot,
    PricingEstimate, PricingRequest,
};
use factory_core::roles::{profile_for, RoleKind, RoleProfile, Stage};
use factory_core::runtime::{wait_error_is_transient, RuntimeClient};
use factory_core::budget::{self, BudgetStatus, BudgetStore};
use factory_core::change::{
    AnalysisAdmission, ChangeKind, ChangeRecord, ChangeState, ChangeStore, ExternalAdmission,
    ExternalDelivery, ExternalDeliveryStatus, InvalidatedApproval, SourceEntry,
    AUDIT_LABEL_REQ_APPROVAL_INVALIDATED, AUDIT_LABEL_REQ_CHANGE_ANALYZED, AUDIT_LABEL_REQ_REVISED,
    DEFAULT_IMPACT_MAX_DEPTH,
};
use factory_core::compliance::{ReqSpecialist, SrsInput};
use factory_core::membership::MembershipStore;
use factory_core::planning::{
    DispatchAction, DraftSection, LinkedDraft, Milestone, PlanStore, PoolEntry, VersionPlan,
    POOL_REASON_CAPACITY,
};
use factory_core::requirements::{
    build_requirement_set, detect_findings, import_digest, report_digest, ImportAdmission,
    ItemPlan, ReportAdmission, ReportRecord, ReportSlot, RequirementSetRecord, RequirementStore,
    AdjudicationOutcome, FindingKind, AUDIT_LABEL_REQ_FROZEN, AUDIT_LABEL_REQ_OPEN_CONFLICT,
    AUDIT_LABEL_REQ_REPORT_REJECTED,
};
use factory_core::revocation::{revoked_between, RevocationKey, RevocationWatermark};
use factory_core::review_scope::may_sign;
use factory_core::space::{cap_quota, Space, SpaceKind, SpaceStore};
use factory_core::standards::{
    derive_gjb5000b_evidence, Adjudication, Clause, ClauseApplicability, ClauseSignoff,
    ConflictAdjudication, EvidenceKind, EvidenceRecord, ExportTemplate, Gjb438cExport,
    ReadinessReport, StandardCategory, StandardRecord, StandardScope, StandardsStore,
    AUDIT_LABEL_CLAUSE_EXEMPTED, AUDIT_LABEL_CONFLICT_ADJUDICATED, AUDIT_LABEL_EVIDENCE_EXPIRED,
    AUDIT_LABEL_EVIDENCE_REGISTERED, AUDIT_LABEL_GJB438C_EXPORTED,
    AUDIT_LABEL_READINESS_CHECKED, AUDIT_LABEL_STANDARD_CONTROLLED, READINESS_NOTE,
};
use factory_core::provenance::{
    BuildEnvironment, PolicyStatus, ProvenanceBinding, ProvenanceChangeRecord, ProvenanceDependency,
    ProvenanceException, ProvenanceReadinessReport, ProvenanceStore, RulePack, RulePackStatus,
    SignatureAlgorithm, SignaturePolicyRecord, SignatureSubmission, SignatureVerification,
    SignerRevocationAction, SignerRevocationRecord, ToolIdentity, TrustRoot,
    AUDIT_LABEL_PROVENANCE_EVIDENCE, AUDIT_LABEL_PROVENANCE_EXPIRED, AUDIT_LABEL_PROVENANCE_REVIEWED,
    AUDIT_LABEL_SIGNATURE_REJECTED, AUDIT_LABEL_SIGNATURE_VERIFIED, AUDIT_LABEL_SIGPOLICY_CONTROLLED,
    AUDIT_LABEL_SIGNER_REVOKED,
};
use factory_core::promotion::{
    ApprovalBinding, ApprovalObjectKind, ApprovalRecord, ApprovalRequest, AssessmentConclusion,
    AssessmentRecord, AssuranceMaterials, AssuranceReport,
    AssuranceScopeConfirmation, ClassificationLevel, ClassificationMark, CrossDomainApproval,
    LibraryStage, PolicyReplayRecord, PolicyVersionRecord, PolicyVersionStatus, PromotionRecord,
    PromotionRequest, PromotionStore, QualityStatusExport, RecheckContext, RecheckOutcome,
    RecheckReport, ReleaseGateReport, ReplayAuthorization, StageEntry, TestCase, TestResultRecord,
    WorkOrderPin, AUDIT_LABEL_APPROVAL_REJECTED, AUDIT_LABEL_ASSURANCE_REJECTED,
    AUDIT_LABEL_PROMOTION_REJECTED,
    AUDIT_LABEL_QUALITY_EVIDENCE, AUDIT_LABEL_QUALITY_EXPIRED, AUDIT_LABEL_QUALITY_REVIEWED,
    AUDIT_LABEL_RECHECK_FAILED, AUDIT_LABEL_REPLAY_DENIED, AUDIT_LABEL_TEST_GATE_BLOCKED,
    AUDIT_LABEL_UNASSESSED,
};
use factory_core::tickets::{Ticket, TicketParty, TicketStatus, TicketStore};
use factory_core::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp, ToolGrantRecord};
use factory_core::workflow::{
    next_stage, now_ms, primary_role_for_stage, AgentExit, ArtifactRef, StageEvent, WorkItem,
    WorkItemStatus, WorkflowStore,
};
use factory_core::workflow_event::{
    internal_event_id, Admission, EventHoldQueue, EventLogEntry, WorkflowEvent, WorkflowEventLog,
    AUDIT_LABEL_EVENT_DIGEST_CONFLICT, AUDIT_LABEL_EVENT_REPLAYED,
};
use factory_core::workflow_template::{TemplateInstance, TemplateNodeStatus, TemplateStore, WorkflowTemplate};
use factory_toolbus::proxy::{
    LocalToolExecutor, Prepared, PreparedCall, ToolAuditEntry, ToolExecError, ToolExecutor,
    ToolProxyEngine, AUDIT_MEM_CAP,
};
use factory_toolbus::{
    ToolHealthReport, ToolPlugin, ToolProxyRequest, ToolProxyResponse, ToolRegistry,
};
use factory_toolbus::apps::{AppPluginMetadata, ToolError};
use rongos_app::AppError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::sync::atomic::{AtomicUsize, Ordering};

pub mod apps;
pub mod auth;
pub mod cred;
pub mod http;
pub mod limits;
pub use apps::{AppDiscovery, EnabledApp};

pub const FACTORY_SOCK_PATH: &str = "/run/rongos/factoryd.sock";
pub const DEFAULT_STATE_PATH: &str = "/var/lib/rongos/factory/factory.state.json";
pub const DEFAULT_AUDIT_PATH: &str = "/var/lib/rongos/factory/audit.jsonl";
pub const DEFAULT_SPACES_ROOT: &str = "/var/lib/rongos/spaces";
pub const DEFAULT_GATEWAY_LEDGER_PATH: &str = "/var/lib/rongos/gateway/ledger.json";
pub const DEFAULT_PROC_DIR: &str = "/proc/fs/agents";
pub const DEFAULT_TOOLS_DIR: &str = "/etc/rongos/tools.d";
pub const DEFAULT_SHARED_ROOT: &str = "/var/lib/rongos/shared";
pub const DEFAULT_WORKSPACES_ROOT: &str = "/var/lib/rongos/workspaces";
pub const DEFAULT_ACTORS_PATH: &str = "/etc/rongos/factory/actors.toml";
pub const DEFAULT_TOKENS_PATH: &str = "/etc/rongos/factory/tokens.toml";
pub const DEFAULT_MEMBERSHIPS_PATH: &str = "/etc/rongos/factory/memberships.toml";
pub const DEFAULT_APP_REGISTRY_PATH: &str = "/var/lib/rongos/apps/registry.json";

/// 启动时从审计日志尾部读回的最大行数。
const AUDIT_TAIL_LINES: usize = 2 * AUDIT_MEM_CAP;

/// 退出等待的重试上限与退避：底座暂时连不上时（agentd 还没起、socket 抖动）不能把等待线程悄悄丢掉。
const WAIT_RETRY_MAX: u32 = 30;
const WAIT_RETRY_BASE_MS: u64 = 200;
const WAIT_RETRY_CAP_MS: u64 = 5_000;

/// 同时等待健康探测门闩的探测数上限。超出立即返回 `EAGAIN`，不让健康探测占满监听器的连接名额。
const MAX_HEALTH_WAITERS: usize = 4;

#[test]
fn client_socket_uses_a_real_bundle_socket_and_keeps_the_legacy_fallback() {
    let dir = std::env::temp_dir().join(format!("fs-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("factoryd.sock");
    let path = socket.to_str().unwrap();
    assert_eq!(default_factory_socket(path), FACTORY_SOCK_PATH);
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    assert_eq!(default_factory_socket(path), path);
    drop(listener);
    std::fs::remove_dir_all(dir).unwrap();
}

pub fn factory_sock_path() -> String {
    std::env::var("RONGOS_FACTORY_SOCK")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            default_factory_socket("/run/rongos/apps/org.rongos.factory/factoryd.sock").to_owned()
        })
}

fn default_factory_socket(app_socket: &str) -> &str {
    use std::os::unix::fs::FileTypeExt;
    if std::fs::symlink_metadata(app_socket).is_ok_and(|m| m.file_type().is_socket()) {
        app_socket
    } else {
        FACTORY_SOCK_PATH
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum FactoryRequest {
    // —— 空间与工具链 ——
    SpaceCreate(Space),
    SpaceArchive { space_id: String },
    SpaceList,
    SpaceEffectiveQuota { space_id: String },
    /// 查询空间所属部门的预算池水位
    SpaceBudget { space_id: String },
    /// 设置部门空间的 token 预算池（0 = 取消池）
    SpaceSetBudget { space_id: String, token_budget: u64 },
    ToolRegister(ToolPlugin),
    ToolList,
    ToolReload,
    /// Reload validated enabled App Bundle plugins without restarting the system services.
    AppReload,
    ToolHealthCheck,
    /// 签发 HTTP 访问令牌（仅 Admin），令牌原文只在响应里出现一次
    TokenAdd { actor: String, role: ActorRole },
    DispatchTask {
        space_id: String,
        role: RoleKind,
        workspace: String,
        prompt: String,
        #[serde(default)]
        extra_quota: Option<Quota>,
        #[serde(default)]
        line: Option<String>,
    },
    // —— 五态工作流与人工审批门禁（联动 DEEP 挂起）——
    WorkflowCreate {
        id: String,
        space_id: String,
        title: String,
        description: String,
        workspace: String,
        #[serde(default)]
        line: Option<String>,
    },
    WorkflowList,
    WorkflowGet { id: String },
    WorkflowAdvance {
        id: String,
        #[serde(default)]
        artifact: Option<ArtifactRef>,
    },
    WorkflowPauseForGate {
        id: String,
        gate_reason: String,
    },
    WorkflowApproveGate {
        id: String,
    },
    WorkflowRejectGate {
        id: String,
        reason: String,
    },
    /// 重试当前阶段：终止旧 Agent，用同一阶段提示重新派发
    WorkflowRetryStage {
        id: String,
    },
    // —— 07.1 版本化流程模板（有向边校验与并行汇合）——
    /// 注册（或更新）版本化流程模板；入库校验（悬空边、无上限回环等）失败只拒本次
    TemplateRegister(WorkflowTemplate),
    /// 模板查询：可按模板 ID 过滤；非 Admin 按可见域过滤
    TemplateList {
        #[serde(default)]
        template_id: Option<String>,
    },
    /// 07.1 从模板版本创建实例（提交人为认证调用方，供审批节点独立签署比对）
    TemplateInstanceStart {
        instance_id: String,
        template_id: String,
        version: String,
    },
    /// 实例节点完成回调（汇合传播、重复回调拒绝与审计）
    TemplateNodeComplete {
        instance_id: String,
        step_id: String,
    },
    /// 实例节点重试（按模板 max_attempts 上限递增尝试号）
    TemplateNodeRetry {
        instance_id: String,
        step_id: String,
    },
    /// 审批节点人工放行（走五态门禁同款 `may_sign` 独立签署强制）
    TemplateNodeApprove {
        instance_id: String,
        step_id: String,
    },
    /// 实例超时巡检（记录超时事件并触发补偿，不自动推进审批）
    TemplateInstanceTick {
        instance_id: String,
    },
    /// 07.3 观测步骤单独触发：观测类（ai-observe）步骤不随链自动激活，由此显式
    /// 触发执行；其失败不推进任何审批门禁
    TemplateNodeObserve {
        instance_id: String,
        step_id: String,
    },
    /// 07.3 需求变更重开（2.04）：重开该步骤并按模板依赖边把下游标记失效（stale），
    /// 受影响的审批门禁重新生效（需重新 may_sign 审批）
    TemplateNodeChange {
        instance_id: String,
        step_id: String,
    },
    /// 实例查询：可按实例 ID 过滤；非 Admin 按可见域过滤
    TemplateInstanceList {
        #[serde(default)]
        instance_id: Option<String>,
    },
    // —— 07.2 业务事件：数据交换总线的投递/重投与订阅游标拉取（6.02）——
    /// 事件投递/重投：按幂等键（组织+工单+步骤+尝试号）经 `apply_once` 判定——
    /// 新键与业务结果（实例状态变更）同事务落盘；同摘要回放原结果；异文拒绝。
    /// 摘要由本端从原始业务输入（payload）规范化计算，发送端不得自带摘要。
    WorkflowEventDeliver {
        event_id: String,
        /// 因果 ID：前驱事件 ID（缺省 = 无前驱）
        #[serde(default)]
        causal_id: Option<String>,
        organization: String,
        space_id: String,
        /// 工单（模板实例 ID）
        workflow_id: String,
        step: String,
        attempt: u32,
        /// 原始业务输入（规范化后参与摘要）
        #[serde(default)]
        payload: String,
    },
    /// 订阅面游标增量拉取已提交事件（对外事件日志；不暴露 WAL 物理文件）
    WorkflowEventPull {
        /// 已确认游标（seq；只拉 seq 严格更大的条目）
        #[serde(default)]
        after: u64,
        /// 单次上限（0 = 默认 64，超上限截断）
        #[serde(default = "default_event_pull_limit")]
        limit: u32,
    },
    /// 07.3 订阅者游标确认：推进保留水位 = 全部订阅者已确认游标的最小值，
    /// 水位前的已确认事件从快照裁剪（回执索引保留，判重不受影响）
    WorkflowEventConfirm {
        subscriber: String,
        cursor: u64,
    },
    // —— 06.1 需求工作台：导入、条目确认与三专家独立报告（3.01/3.02/3.06/6.05）——
    /// 需求集导入：原文按确定性规则拆为编号条目（core 纯函数）；同（组织+需求集+
    /// 来源+版本）重复导入不重建需求——回放原结果（`replayed` 审计），同键异文冲突
    /// 拒绝；同来源新版本（rev 递增）新建一代记录，旧版本留存
    RequirementImport {
        organization: String,
        space_id: String,
        set_id: String,
        rev: u64,
        source_id: String,
        /// 原文锚点：页段或时间码（如 "p3#7"、"00:12:34"）
        source_anchor: String,
        /// 导入原文（一段含多约束的文本）
        source_text: String,
        /// 条目元数据（按拆分序号对齐：验收条目/负责人/迭代容量；空 = 全部默认）
        #[serde(default)]
        items: Vec<ItemPlan>,
    },
    /// 条目确认（draft → confirmed，记录确认人；对照原文锚点逐条确认）
    RequirementItemConfirm {
        organization: String,
        set_id: String,
        rev: u64,
        item_id: String,
    },
    /// 专家报告提交：按（需求集版本 × 专家 × 尝试号）单槽幂等——同摘要回放原结果
    /// （`replayed`）、异文冲突拒绝（`digest-conflict`）；`failure` 显式记录失败状态，
    /// 不静默丢弃。治理专家的重复/冲突检测结果由服务端对当前条目集确定性推导
    RequirementReportSubmit {
        organization: String,
        set_id: String,
        rev: u64,
        specialist: ReqSpecialist,
        attempt: u32,
        /// 该专家本次运行的独立 aid
        aid: Aid,
        summary: String,
        #[serde(default)]
        failure: Option<String>,
    },
    /// 专家报告驳回（裁决人 = 认证调用方）：仅该专家槽尝试号递增重做，
    /// 另两份报告与已确认条目不动
    RequirementReportReject {
        organization: String,
        set_id: String,
        rev: u64,
        specialist: ReqSpecialist,
        reason: String,
    },
    /// 需求集查询：可按需求集 ID 过滤；非 Admin 按可见域过滤
    RequirementList {
        #[serde(default)]
        set_id: Option<String>,
    },
    // —— 06.2 需求工作台：人工裁决、基线冻结、里程碑排期、可回链草案与版本计划派发 ——
    /// 人工裁决：治理列出的重复/冲突对由认证调用方裁定（结果枚举钉死；裁决记录
    /// 内嵌双方原文差异；同一对不重复裁决，非发现对不予裁决）
    RequirementAdjudicate {
        organization: String,
        set_id: String,
        rev: u64,
        left: String,
        right: String,
        outcome: AdjudicationOutcome,
        reason: String,
    },
    /// 基线冻结：三份同版报告 + 未裁决冲突清零（`baseline::freezable` 闸门）才允许
    /// 冻结，产生需求基线（`three-reports` 审计）；阻断拒绝（`open-conflict` 审计，
    /// 错误含未决数与缺失项标识）
    RequirementFreeze {
        organization: String,
        set_id: String,
        rev: u64,
    },
    /// 里程碑排期触发：已冻结基线条目按迭代容量确定性装包，装不下的超量项回需求池
    /// （池记录回池原因 = 容量超限）
    MilestoneSchedule {
        organization: String,
        set_id: String,
        rev: u64,
        milestone_id: String,
        /// 迭代名
        iteration: String,
        /// 发布基线标识（本里程碑对外的发布标识）
        release: String,
        /// 迭代容量（装包上限）
        capacity: u64,
    },
    /// 里程碑查询（迭代/发布基线绑定面与成员条目列表；非 Admin 按可见域过滤）
    MilestoneList {
        #[serde(default)]
        set_id: Option<String>,
    },
    /// 文档草案生成：服务端从冻结基线确定性重建可回链草案（每段携带来源条目 ID）
    RequirementDraftGenerate {
        organization: String,
        set_id: String,
        rev: u64,
    },
    /// 文档草案签发：缺项阻止签发——基线中有批准条目在草案中无对应段 → 拒绝
    /// （显式错误列出缺项条目 ID）；段的文本/验收须与基线逐字节一致（回链可核）
    RequirementDraftIssue {
        organization: String,
        set_id: String,
        rev: u64,
        sections: Vec<DraftSection>,
    },
    /// 版本计划生成：由迭代（里程碑）生成——里程碑条目按角色生成派发项，两组并行
    RequirementVersionPlan {
        organization: String,
        set_id: String,
        rev: u64,
        milestone_id: String,
        plan_id: String,
        /// 派发角色（负责人/专家角色标签）
        role: String,
        /// 两组并行容量
        group_capacity: [u64; 2],
    },
    /// 派发项状态更新（按语义归并）：锁定（显式设置/解除，重排保留）、故障（记录
    /// 历史并按剩余容量/顺序重排）、阻塞（回计划表，显式状态与记录）
    RequirementDispatchUpdate {
        organization: String,
        set_id: String,
        rev: u64,
        plan_id: String,
        item_id: String,
        action: DispatchAction,
    },
    // —— 06.3 变更影响域：变更分析/确认、外部需求更新去重与按来源定位（3.05/9.06）——
    /// 变更分析触发：对同需求集的新版本（rev）与上一版本做条目级 diff，并用影响闭包
    /// 计算受影响对象（设计/提交/测试/文档/发布/工单），深度截断标影响未知；
    /// 同键回放原结果（`replayed` 审计），不重复计算
    RequirementChangeAnalyze {
        organization: String,
        set_id: String,
        rev: u64,
        /// 影响闭包深度上限（0 = 默认 `DEFAULT_IMPACT_MAX_DEPTH`）
        #[serde(default)]
        max_depth: u32,
    },
    /// 变更记录查询：可按需求集 ID 过滤；非 Admin 按可见域过滤
    RequirementChangeList {
        #[serde(default)]
        set_id: Option<String>,
    },
    /// 变更确认（接受变更）：上一版冻结基线与已签发草案的批准态显式失效
    /// （影响未知对象同样不得保留批准）；按批准类动作授权
    RequirementChangeConfirm {
        organization: String,
        set_id: String,
        rev: u64,
    },
    /// 外部需求更新投递（9.06）：按（来源 ID × 修订号）去重——同键同摘要回放
    /// （`replayed`，不重复触发变更分析）、同键异文冲突拒绝；新修订导入并自动
    /// 触发变更分析。真实外部协议适配属专项规格，本请求以进程内调用建模
    RequirementExternalUpdate {
        organization: String,
        space_id: String,
        set_id: String,
        source_id: String,
        rev: u64,
        source_anchor: String,
        source_text: String,
        #[serde(default)]
        items: Vec<ItemPlan>,
        /// 影响闭包深度上限（0 = 默认 `DEFAULT_IMPACT_MAX_DEPTH`）
        #[serde(default)]
        max_depth: u32,
    },
    /// 按来源定位（9.06）：该来源交付的全部需求集/版本与历次变更状态；
    /// 非 Admin 按可见域过滤（受影响的项目与版本从该查询面取得）
    RequirementSourceQuery {
        source_id: String,
    },
    // —— 09.1 质量证据中心：标准目录、冲突裁决、438C 受控导出与 5000B 证据化 ——
    /// 标准登记（登记态 = 草稿，不参与核查；受控走显式批准）：类别覆盖
    /// 国标/国军标/行标/集团/开发/岗位六类，同 ID 多版本共存
    StandardsRegister {
        standard_id: String,
        category: StandardCategory,
        version: String,
        /// 适用范围：组织（空 = 该维不限，须按字典序升序去重）
        #[serde(default)]
        organizations: Vec<String>,
        /// 适用范围：空间（空 = 该维不限）
        #[serde(default)]
        spaces: Vec<String>,
        /// 适用范围：对象类型（空 = 该维不限）
        #[serde(default)]
        object_types: Vec<String>,
        /// 来源（正式来源标识；示例用短串）
        source: String,
    },
    /// 标准受控：标准管理员批准生效（受控标准才参与核查，草稿不参与）
    StandardsControl {
        standard_id: String,
        version: String,
    },
    /// 条款登记：隶属（标准 × 版本），带主题标签（跨标准冲突检测键）与文本锚点
    StandardsClauseRegister {
        clause_id: String,
        standard_id: String,
        standard_version: String,
        topic: String,
        anchor: String,
        rule_version: String,
    },
    /// 条款签署登记：技术核查的 proof（条款 × 制品摘要 × 截止时间，严格大于语义）
    StandardsClauseSignoff {
        clause_id: String,
        digest: String,
        valid_until_ms: u64,
    },
    /// 冲突裁决（9.02）：跨标准同主题且适用范围重叠的冲突对由认证调用方裁定，
    /// 枚举钉死（采纳某条款/两者并存按优先序/豁免——豁免带例外期限，过期不豁免）；
    /// 裁决后冲突对不再阻塞
    StandardsAdjudicate {
        left: String,
        right: String,
        outcome: Adjudication,
        basis: String,
    },
    /// 标准查询：可按标准 ID 过滤；非 Admin 按适用范围（组织/空间）过滤到可见域
    StandardsList {
        #[serde(default)]
        standard_id: Option<String>,
    },
    /// 逐条适用与豁免清单（出口）：按组织/空间/对象类型过滤，每条款带适用标准
    /// 版本/豁免状态/依据（豁免过期恢复适用并注明）
    StandardsApplicability {
        organization: String,
        space_id: String,
        object_type: String,
    },
    /// 438C 导出模板登记（未授权态；授权模板才可导出）
    StandardsTemplateRegister {
        template_id: String,
        version: String,
    },
    /// 438C 导出模板授权（授权人 = 认证调用方）
    StandardsTemplateAuthorize {
        template_id: String,
        version: String,
    },
    /// 438C 受控导出（6.13）：授权模板下产出结构化导出物（模板版本/正文/引用清单/
    /// 可审计缺项清单——输入缺失与适用条款缺签署逐项列出）；同输入同导出（确定性重建）
    Gjb438cExportCreate {
        export_id: String,
        template_id: String,
        template_version: String,
        organization: String,
        space_id: String,
        object_type: String,
        /// 本次导出所依据的制品/基线摘要（条款签署须与该摘要一致）
        artifact_digest: String,
        input: SrsInput,
        /// 引用清单（来源条目/证据的回链 ID）
        #[serde(default)]
        references: Vec<String>,
    },
    /// 5000B 证据记录登记（6.12）：真实工具记录（工具身份/构建 ID/制品摘要/来源
    /// 引用），登记时已过期拒绝（`expired`）。准出布尔只从登记记录推导——本接口
    /// 家族不存在接受调用方布尔的入口
    EvidenceRegister {
        organization: String,
        space_id: String,
        record_id: String,
        kind: EvidenceKind,
        tool_identity: String,
        build_id: String,
        artifact_digest: String,
        /// 有效期截止（严格大于语义：expires_at_ms > now 才计数）
        expires_at_ms: u64,
        source_ref: String,
    },
    /// 5000B 证据包生成与查询 + 技术资料齐备性核查：六布尔由登记证据推导（存在 +
    /// 未过期 + 制品摘要匹配）、适用条款过 `clause_check::supported`、适用范围内
    /// 未决冲突清零；输出与审计均注明不授予合规认证
    Gjb5000bPackage {
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
    },
    /// 09.2 工具身份登记（2.08 P0）：工具身份是数据——替换供应商工具不改权限判定、
    /// 审计形态、错误码与制品格式（判定路径不对任何 vendor 特判）
    ProvenanceToolRegister {
        vendor: String,
        tool_id: String,
        version: String,
    },
    /// 09.2 签名策略登记（草稿态；受控才生效——标准管理员/主管方显式批准）
    ProvenancePolicyRegister {
        policy_id: String,
        version: String,
        /// 算法标签（固定枚举，实现支持 ed25519；未知算法拒绝）
        algorithm: String,
        /// 信任根集合（主管方确认的数据面内容；代码不硬编码信任根）
        trust_roots: Vec<TrustRoot>,
        required_signers: Vec<String>,
    },
    /// 09.2 签名策略受控（批准人 = 认证调用方；受控策略才参与验签）
    ProvenancePolicyControl {
        policy_id: String,
        version: String,
    },
    /// 09.2 制品来源绑定登记（6.15）：七项绑定齐全（制品摘要/源提交/依赖/构建环境/
    /// 工具身份/签发者；撤销状态另行推导）；工具身份须已登记；同制品任一变更落
    /// 变更记录并逐条入审计（4.03）
    ProvenanceBindingRegister {
        organization: String,
        space_id: String,
        binding_id: String,
        artifact_id: String,
        artifact_digest: String,
        source_commit: String,
        dependencies: Vec<ProvenanceDependency>,
        build_env: BuildEnvironment,
        tool: ToolIdentity,
        signer: String,
    },
    /// 09.2 验签（ring Ed25519）：受控策略 + 策略内信任根 + 未撤销签发者 + 数学验签
    /// 全过才入档；未经验证的签名保持拒绝（验签失败/未知算法/信任根未受控/策略未受控）
    ProvenanceSignatureVerify {
        organization: String,
        space_id: String,
        verification_id: String,
        artifact_digest: String,
        policy_id: String,
        policy_version: String,
        submission: SignatureSubmission,
    },
    /// 09.2 签发者撤销：历史签名与证据不再有效（撤销态参与准出与验签判定）
    ProvenanceSignerRevoke {
        organization: String,
        signer: String,
        reason: String,
    },
    /// 09.2 签发者恢复：撤销台账历史保留；旧验签不复活，须重新审签
    ProvenanceSignerReinstate {
        organization: String,
        signer: String,
        basis: String,
    },
    /// 09.2 离线规则库有效期设置（登记时已过期拒绝 `expired`；须先更新再准出）
    ProvenanceRulePackSet {
        pack_id: String,
        version: String,
        valid_until_ms: u64,
    },
    /// 09.2 离线规则库查询：过期标志可见
    ProvenanceRulePackList,
    /// 09.2 例外审批登记（带期限；只可豁免来源绑定类缺项；过期不豁免）
    ProvenanceExceptionRegister {
        organization: String,
        space_id: String,
        exception_id: String,
        artifact_digest: String,
        requirement: String,
        reason: String,
        valid_until_ms: u64,
    },
    /// 09.2 制品来源准出核查（证据缺失不准出）：规则库须未过期（过期 → `expired`
    /// 拒绝，错误含规则库 ID 与过期时间）；七项绑定齐全、未撤销且签名已验证；缺项
    /// 逐项列出，任一未豁免缺项阻断（passed=false）
    ProvenanceReleaseGate {
        organization: String,
        space_id: String,
        artifact_digest: String,
        /// 本次准出所依据的离线规则库复合键（`规则库 ID@版本`）
        #[serde(default)]
        rule_packs: Vec<String>,
    },
    // —— 09.3 晋升链路与重核、分级与跨域、未评定显示与制度钉版 ——
    /// 制品入库登记（开发库）：受控库/产品库只能经逐级晋升进入，不接受直接登记。
    /// 作者基准取认证调用方（不采信自报作者）：`author` 可省略或须与调用方一致
    PromotionStageRegister {
        organization: String,
        space_id: String,
        artifact_digest: String,
        /// 自报作者：只接受与认证调用方一致或留空（作者基准 = 认证调用方）
        #[serde(default)]
        author: String,
    },
    /// 逐级晋升（1.14）：dev→controlled→product，同一摘要不得跳级、不得回退或重复；
    /// 晋升时五项重核（适用范围/分级/跨域授权/签署独立性/例外期限）在决策时刻重算
    PromotionCreate {
        promotion_id: String,
        organization: String,
        /// 源空间（制品当前所在库）
        space_id: String,
        /// 目标空间（缺省 = 源空间，即域内晋升）
        #[serde(default)]
        target_space_id: Option<String>,
        artifact_digest: String,
        to_stage: LibraryStage,
        /// 本次晋升核查所按的对象类型
        object_type: String,
    },
    /// 晋升/审批重核查询（09.3，只读显示面）：五项 + 测评结论在**查询时刻**重算，不缓存
    /// 旧判定；签署独立性按**已记录的实际签署人**判定（不按读者身份），尚无签署记录时
    /// 待签署人判定；作者取入库登记
    QualityRecheck {
        organization: String,
        space_id: String,
        #[serde(default)]
        target_space_id: Option<String>,
        object_type: String,
        artifact_digest: String,
    },
    /// 未评定显示 + 审计导出：缺制度版本或缺测评结论时显式未评定，导出面仍可用并带
    /// 未评定标志（含晋升历史与评价记录）
    QualityStatus {
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
    },
    /// 09.3 审批时刻重核（带摘要的审批条目）：审批时刻从入库登记取作者、认证调用方为批准
    /// 人，按同一 `recheck` 五项 + 测评结论重算；非 Passed 拒绝审批并落审计（不落审批记录）
    QualityApprove {
        approval_id: String,
        organization: String,
        space_id: String,
        #[serde(default)]
        target_space_id: Option<String>,
        artifact_digest: String,
        object_type: String,
        subject: String,
    },
    /// 09.3 审批对象→制品摘要绑定：把 05 工单门禁或 07 模板审批节点绑定到制品摘要；绑定
    /// 存在时对应审批动作在决策时刻强制走同一 `recheck`（非 Passed 拒绝审批）
    ApprovalObjectBind {
        object_kind: ApprovalObjectKind,
        object_id: String,
        /// 模板审批节点的步骤（模板审批节点必填；工单门禁不得带）
        #[serde(default)]
        step_id: Option<String>,
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
    },
    /// 分级标记登记（6.14）：密级越高越需要跨域授权
    ClassificationMarkSet {
        organization: String,
        space_id: String,
        artifact_digest: String,
        level: ClassificationLevel,
    },
    /// 跨域授权登记（带期限；过期不授权）
    CrossDomainApprove {
        approval_id: String,
        organization: String,
        /// 授权覆盖的目标空间
        space_id: String,
        /// 源空间（缺省 = 目标空间）
        #[serde(default)]
        from_space_id: Option<String>,
        artifact_digest: String,
        reason: String,
        valid_until_ms: u64,
    },
    /// 主管方测评结论登记（结论缺失/过期 → 未评定）
    AssessmentRegister {
        assessment_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        /// 主管方
        authority: String,
        conclusion: AssessmentConclusion,
        materials_ref: String,
        valid_until_ms: u64,
    },
    /// 测试结果记录登记（1.06）：达标只从测试项结果推导；进程退出码只入档不作判据
    TestResultRegister {
        result_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        tool_identity: String,
        build_id: String,
        /// 进程退出码（仅供参考——不作为达标判据）
        process_exit_code: i32,
        cases: Vec<TestCase>,
        source_ref: String,
    },
    /// 发布前质量门禁核查 + 评价回写（1.06）：未达标（含无记录）阻断发布
    ReleaseQualityGate {
        evaluation_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        /// 评价条目
        subject: String,
    },
    /// 分保适用制度与范围确认（6.14 前置）：未确认不得进入后续核查
    AssuranceScopeConfirm {
        confirmation_id: String,
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
        /// 已确认的受控制度版本（`标准 ID@版本`）
        standards: Vec<String>,
    },
    /// 分保材料登记（审计材料 + 测评材料引用）
    AssuranceMaterialsRegister {
        materials_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        audit_ref: String,
        assessment_ref: String,
    },
    /// 分保/分级核查（6.14）：先确认适用制度和范围，再逐项验分级标记、跨域审批、
    /// 审计材料与测评材料，缺项逐项列出
    AssuranceCheck {
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
    },
    /// 制度版本登记（草稿态；受控走显式批准）
    PolicyVersionRegister {
        policy_id: String,
        version: String,
        source: String,
    },
    /// 制度版本受控（受控版本才参与工单钉版）
    PolicyVersionControl {
        policy_id: String,
        version: String,
    },
    /// 工单钉版（9.03）：创建时钉该制度最新受控版本；工单只钉一次
    WorkOrderPin {
        work_order_id: String,
        organization: String,
        space_id: String,
        policy_id: String,
    },
    /// 重放授权登记（须指向该工单钉死的版本；带期限）
    ReplayAuthorizationRegister {
        authorization_id: String,
        work_order_id: String,
        policy_id: String,
        version: String,
        valid_until_ms: u64,
    },
    /// 旧工单在授权下重放原版（9.03）：未授权重放被拒
    PolicyReplay {
        replay_id: String,
        work_order_id: String,
    },
    // —— 共享资源库 ——
    AssetRegister(AssetRecord),
    AssetPromote { id: String },
    AssetSearch {
        #[serde(default)]
        kind: Option<AssetKind>,
        #[serde(default)]
        keyword: Option<String>,
        #[serde(default)]
        verified_only: bool,
    },
    // —— 受控 UDS Tool Proxy ——
    ToolProxy(ToolProxyRequest),
    // —— 体制规制、定价分析、效能度量与运行侧三方工单 ——
    GovernanceCheck {
        action: Action,
        target: String,
    },
    AuditList,
    /// 05.3 岗位会签台账查询（非 Admin 按可见域过滤）
    CountersignList,
    PriceEstimate(PricingRequest),
    EfficiencyReport,
    TicketOpen {
        id: String,
        space_id: String,
        reporter: String,
        reporter_party: TicketParty,
        title: String,
        detail: String,
    },
    TicketTriage {
        id: String,
        ops_owner: String,
    },
    TicketEscalateToWorkflow {
        ticket_id: String,
        workflow_id: String,
        workspace: String,
        #[serde(default)]
        line: Option<String>,
    },
    TicketResolve {
        id: String,
        resolution: String,
    },
    TicketClose {
        id: String,
    },
    TicketList,
    // —— 特色分厂（嵌入式生产线 / 构件式生产线）与云边端组装部署 ——
    LineLoadPack {
        kind: LineKind,
    },
    AssemblyBuildDeployment {
        plan: AssemblyPlan,
        #[serde(default = "default_true")]
        require_verified: bool,
    },
    /// P5: 物理组装构件、生成入口脚本与部署描述符（只产出文件，不在宿主执行）
    AssemblyExecute {
        plan: AssemblyPlan,
    },
    AppResources,
}

fn default_true() -> bool {
    true
}

/// 订阅面单次拉取的默认条数（与 core 的 `DEFAULT_EVENT_PULL_LIMIT` 一致）
fn default_event_pull_limit() -> u32 {
    factory_core::workflow_event::DEFAULT_EVENT_PULL_LIMIT as u32
}

/// 05.2/05.3 独立质保签署与岗位会签认定的 QA 类岗位（05.1 六键成员关系里的 post）。
/// 匹配只认这个精确字面量："QA"、"Qa" 等其他拼写一律不认定为 QA 岗位（fail-close）；
/// 岗位到职责的细则以评审后的专项规格为准。
const QA_POST: &str = "qa";

/// 成员关系任期的当前时刻（epoch 秒，与 `membership::Term` 的口径一致）
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 组装错误到控制面错误码的映射：构件资产不存在是 ESRCH，其余是 EINVAL
fn assembly_err(err: AssemblyError) -> FactoryResponse {
    match err {
        AssemblyError::NotFound(msg) => FactoryResponse::Err { code: abi::ESRCH, message: msg },
        AssemblyError::Invalid(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
    }
}

/// 06.3 变更类型的审计/展示标签
fn change_kind_label(kind: &ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Modified { .. } => "modified",
    }
}

/// 当前阶段 Agent 的状态判定结果
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StageOutcome {
    Running,
    Suspended,
    Exited(AgentExit),
    Unknown,
}

/// 正常退出：退出码 0 且没有信号
fn exit_is_ok(exit: &AgentExit) -> bool {
    exit.code == Some(0) && exit.signal.is_none()
}

/// 09.1 冲突裁决条款对的规范化顺序（与 core `StandardsStore::adjudicate` 同口径：
/// 按字节序升序）。成员层校验与审计目标都用规范化后的顺序，使结果与调用方给的
/// 参数顺序无关。
fn normalized_conflict_pair<'a>(left: &'a str, right: &'a str) -> (&'a str, &'a str) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

/// 穷举式映射：每个 FactoryRequest 必须显式对应所需 RBAC Action（编译期防遗漏）
pub fn required_action(req: &FactoryRequest, workflows: &WorkflowStore) -> Option<(Action, String)> {
    match req {
        FactoryRequest::SpaceCreate(s) => Some((Action::SpaceManage, format!("space:{}", s.id))),
        FactoryRequest::SpaceArchive { space_id } => {
            Some((Action::SpaceManage, format!("space:{space_id}")))
        }
        FactoryRequest::SpaceList | FactoryRequest::SpaceEffectiveQuota { .. } => {
            Some((Action::MetricsRead, "space:read".into()))
        }
        FactoryRequest::SpaceBudget { .. } => Some((Action::MetricsRead, "budget:read".into())),
        FactoryRequest::SpaceSetBudget { space_id, .. } => {
            Some((Action::SpaceManage, format!("budget:{space_id}")))
        }
        FactoryRequest::ToolRegister(p) => Some((Action::ToolManage, format!("tool:{}", p.id))),
        FactoryRequest::ToolReload => Some((Action::ToolManage, "tool:reload".into())),
        FactoryRequest::AppReload => Some((Action::ToolManage, "app:reload".into())),
        FactoryRequest::AppResources | FactoryRequest::ToolList | FactoryRequest::ToolHealthCheck => {
            Some((Action::MetricsRead, "tool:list".into()))
        }
        FactoryRequest::TokenAdd { actor, .. } => {
            Some((Action::TokenManage, format!("token:{actor}")))
        }
        FactoryRequest::LineLoadPack { kind } => {
            Some((Action::ToolManage, format!("line:{kind:?}")))
        }
        FactoryRequest::DispatchTask { space_id, .. } => {
            Some((Action::WorkflowCreate, format!("dispatch:{space_id}")))
        }
        FactoryRequest::WorkflowCreate { id, .. } => {
            Some((Action::WorkflowCreate, format!("workflow:{id}")))
        }
        FactoryRequest::WorkflowList | FactoryRequest::WorkflowGet { .. } => {
            Some((Action::MetricsRead, "workflow:read".into()))
        }
        FactoryRequest::WorkflowAdvance { id, .. }
        | FactoryRequest::WorkflowPauseForGate { id, .. }
        | FactoryRequest::WorkflowRetryStage { id } => {
            Some((Action::WorkflowAdvance, format!("workflow:{id}")))
        }
        FactoryRequest::WorkflowApproveGate { id, .. } => {
            let act = match workflows.get(id).map(|w| w.current_stage) {
                Some(Stage::OpsMaintain) => Action::ApproveOpsGate,
                _ => Action::ApproveDesignGate,
            };
            Some((act, format!("gate:{id}")))
        }
        FactoryRequest::WorkflowRejectGate { id, .. } => {
            Some((Action::RejectGate, format!("gate:{id}")))
        }
        FactoryRequest::TemplateRegister(t) => {
            Some((Action::WorkflowCreate, format!("template:{}@{}", t.id, t.version)))
        }
        FactoryRequest::TemplateList { .. } => Some((Action::MetricsRead, "template:list".into())),
        FactoryRequest::TemplateInstanceStart { instance_id, .. } => {
            Some((Action::WorkflowCreate, format!("instance:{instance_id}")))
        }
        FactoryRequest::TemplateNodeComplete { instance_id, .. }
        | FactoryRequest::TemplateNodeRetry { instance_id, .. }
        | FactoryRequest::TemplateNodeObserve { instance_id, .. }
        | FactoryRequest::TemplateNodeChange { instance_id, .. }
        | FactoryRequest::TemplateInstanceTick { instance_id } => {
            Some((Action::WorkflowAdvance, format!("instance:{instance_id}")))
        }
        // 模板审批节点统一按设计门禁动作授权；独立签署（may_sign）在成员层强制
        FactoryRequest::TemplateNodeApprove { instance_id, step_id } => {
            Some((Action::ApproveDesignGate, format!("instance:{instance_id}#{step_id}")))
        }
        FactoryRequest::TemplateInstanceList { .. } => {
            Some((Action::MetricsRead, "instance:list".into()))
        }
        FactoryRequest::WorkflowEventDeliver { event_id, .. } => {
            Some((Action::WorkflowAdvance, format!("event:{event_id}")))
        }
        FactoryRequest::WorkflowEventPull { .. } => Some((Action::MetricsRead, "events:read".into())),
        // 07.3 订阅游标确认：推进事件日志保留水位（状态写），按工作流推进动作授权
        FactoryRequest::WorkflowEventConfirm { subscriber, .. } => {
            Some((Action::WorkflowAdvance, format!("events:confirm:{subscriber}")))
        }
        // 06.1 需求工作台：导入按创建类动作，确认/报告提交按推进类动作，
        // 报告驳回按驳回类动作（角色闸门），查询按只读动作（成员可见域在派发层过滤）
        FactoryRequest::RequirementImport { organization, set_id, rev, .. } => {
            Some((Action::WorkflowCreate, format!("requirement:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementItemConfirm { organization, set_id, rev, item_id } => {
            Some((Action::WorkflowAdvance, format!("requirement:{organization}@{set_id}:{rev}#{item_id}")))
        }
        FactoryRequest::RequirementReportSubmit { organization, set_id, rev, specialist, attempt, .. } => {
            Some((
                Action::WorkflowAdvance,
                format!("req-report:{organization}@{set_id}:{rev}:{}:{attempt}", specialist.as_label()),
            ))
        }
        FactoryRequest::RequirementReportReject { organization, set_id, rev, specialist, .. } => {
            Some((
                Action::RejectGate,
                format!("req-report:{organization}@{set_id}:{rev}:{}", specialist.as_label()),
            ))
        }
        FactoryRequest::RequirementList { .. } => {
            Some((Action::MetricsRead, "requirement:list".into()))
        }
        // 06.2 需求工作台：裁决按推进类动作（推进需求集走向可冻结），冻结与草案签发
        // 按批准类动作（基线批准/文档签发），排期与版本计划按创建类动作，派发更新按
        // 推进类动作，查询按只读动作（成员可见域在派发层过滤）
        FactoryRequest::RequirementAdjudicate { organization, set_id, rev, left, right, .. } => {
            Some((
                Action::WorkflowAdvance,
                format!("requirement:{organization}@{set_id}:{rev}#{left}|{right}"),
            ))
        }
        FactoryRequest::RequirementFreeze { organization, set_id, rev } => {
            Some((Action::ApproveDesignGate, format!("requirement:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::MilestoneSchedule { milestone_id, .. } => {
            Some((Action::WorkflowCreate, format!("milestone:{milestone_id}")))
        }
        FactoryRequest::MilestoneList { .. } => Some((Action::MetricsRead, "milestone:list".into())),
        FactoryRequest::RequirementDraftGenerate { organization, set_id, rev } => {
            Some((Action::WorkflowAdvance, format!("req-draft:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementDraftIssue { organization, set_id, rev, .. } => {
            Some((Action::ApproveDesignGate, format!("req-draft:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementVersionPlan { plan_id, .. } => {
            Some((Action::WorkflowCreate, format!("plan:{plan_id}")))
        }
        FactoryRequest::RequirementDispatchUpdate { plan_id, item_id, .. } => {
            Some((Action::WorkflowAdvance, format!("plan:{plan_id}#{item_id}")))
        }
        // 06.3 变更影响域：分析按推进类动作，确认（批准失效/接受变更）按批准类动作，
        // 外部更新投递按创建类动作，查询按只读动作（成员可见域在派发层过滤）
        FactoryRequest::RequirementChangeAnalyze { organization, set_id, rev, .. } => {
            Some((Action::WorkflowAdvance, format!("req-change:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementChangeList { .. } => {
            Some((Action::MetricsRead, "req-change:list".into()))
        }
        FactoryRequest::RequirementChangeConfirm { organization, set_id, rev } => {
            Some((Action::ApproveDesignGate, format!("req-change:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementExternalUpdate { organization, set_id, rev, .. } => {
            Some((Action::WorkflowCreate, format!("requirement:{organization}@{set_id}:{rev}")))
        }
        FactoryRequest::RequirementSourceQuery { .. } => {
            Some((Action::MetricsRead, "requirement:source:query".into()))
        }
        // 09.1 质量证据中心：标准/条款/模板登记按创建类动作，受控与模板授权按批准类
        // 动作（标准管理员/授权人 = 认证调用方），裁决与条款签署按推进类动作，证据
        // 登记按创建类动作，查询与证据包按只读动作（成员可见域在派发层过滤）
        FactoryRequest::StandardsRegister { standard_id, version, .. } => {
            Some((Action::WorkflowCreate, format!("standard:{standard_id}@{version}")))
        }
        FactoryRequest::StandardsControl { standard_id, version } => {
            Some((Action::ApproveDesignGate, format!("standard:{standard_id}@{version}")))
        }
        FactoryRequest::StandardsClauseRegister { clause_id, .. } => {
            Some((Action::WorkflowCreate, format!("clause:{clause_id}")))
        }
        FactoryRequest::StandardsClauseSignoff { clause_id, .. } => {
            Some((Action::WorkflowAdvance, format!("clause:{clause_id}#signoff")))
        }
        FactoryRequest::StandardsAdjudicate { left, right, .. } => {
            // 审计目标按规范化顺序（与 core `adjudicate` 同口径），不随调用方参数顺序漂移
            let (left, right) = normalized_conflict_pair(left, right);
            Some((Action::WorkflowAdvance, format!("standards-conflict:{left}|{right}")))
        }
        FactoryRequest::StandardsList { .. } => {
            Some((Action::MetricsRead, "standards:list".into()))
        }
        FactoryRequest::StandardsApplicability { organization, space_id, object_type } => Some((
            Action::MetricsRead,
            format!("standards:applicability:{organization}:{space_id}:{object_type}"),
        )),
        FactoryRequest::StandardsTemplateRegister { template_id, version } => {
            Some((Action::WorkflowCreate, format!("doc438c:{template_id}@{version}")))
        }
        FactoryRequest::StandardsTemplateAuthorize { template_id, version } => {
            Some((Action::ApproveDesignGate, format!("doc438c:{template_id}@{version}")))
        }
        FactoryRequest::Gjb438cExportCreate { export_id, .. } => {
            Some((Action::WorkflowAdvance, format!("export438c:{export_id}")))
        }
        FactoryRequest::EvidenceRegister { record_id, .. } => {
            Some((Action::WorkflowCreate, format!("evidence:{record_id}")))
        }
        FactoryRequest::Gjb5000bPackage { organization, space_id, object_type, .. } => Some((
            Action::MetricsRead,
            format!("readiness:{organization}:{space_id}:{object_type}"),
        )),
        // 09.2 制品来源与签名策略：工具/策略/绑定/规则库登记按创建类动作，策略受控、
        // 签发者撤销/恢复与例外审批按批准类动作（标准管理员/主管方 = 认证调用方），
        // 验签按推进类动作，规则库查询与准出核查按只读动作（带空间的请求在派发层
        // 做成员层校验；规则库/策略/工具身份/签发者台账是工厂级对象，沿用既有 RBAC）
        FactoryRequest::ProvenanceToolRegister { vendor, tool_id, version } => Some((
            Action::WorkflowCreate,
            format!("provenance-tool:{vendor}/{tool_id}@{version}"),
        )),
        FactoryRequest::ProvenancePolicyRegister { policy_id, version, .. } => {
            Some((Action::WorkflowCreate, format!("sigpolicy:{policy_id}@{version}")))
        }
        FactoryRequest::ProvenancePolicyControl { policy_id, version } => {
            Some((Action::ApproveDesignGate, format!("sigpolicy:{policy_id}@{version}")))
        }
        FactoryRequest::ProvenanceBindingRegister { binding_id, .. } => {
            Some((Action::WorkflowCreate, format!("provenance:{binding_id}")))
        }
        FactoryRequest::ProvenanceSignatureVerify { verification_id, .. } => {
            Some((Action::WorkflowAdvance, format!("signature:{verification_id}")))
        }
        FactoryRequest::ProvenanceSignerRevoke { organization, signer, .. }
        | FactoryRequest::ProvenanceSignerReinstate { organization, signer, .. } => Some((
            Action::ApproveDesignGate,
            format!("signer:{organization}:{signer}"),
        )),
        FactoryRequest::ProvenanceRulePackSet { pack_id, version, .. } => {
            Some((Action::WorkflowCreate, format!("rulepack:{pack_id}@{version}")))
        }
        FactoryRequest::ProvenanceRulePackList => {
            Some((Action::MetricsRead, "rulepack:list".into()))
        }
        FactoryRequest::ProvenanceExceptionRegister { exception_id, .. } => Some((
            Action::ApproveDesignGate,
            format!("provenance-exception:{exception_id}"),
        )),
        FactoryRequest::ProvenanceReleaseGate { organization, space_id, artifact_digest, .. } => {
            Some((
                Action::MetricsRead,
                format!("release:{organization}:{space_id}:{artifact_digest}"),
            ))
        }
        // 09.3 晋升链路与重核、分级与跨域、未评定显示与制度钉版：库登记/测试结果/
        // 制度版本登记与工单钉版按创建类动作，逐级晋升按资产晋升（发布类）动作，
        // 分级标记与发布前质量门禁按工作流推进动作，跨域授权/分保范围确认/主管方
        // 测评结论/制度受控/重放授权按批准类动作（认证调用方 = 批准人），重核查询、
        // 未评定导出与分保核查按只读动作（带空间请求在派发层做成员层校验；制度版本
        // 与钉版台账是工厂级对象，沿用既有 RBAC）
        FactoryRequest::PromotionStageRegister { organization, space_id, artifact_digest, .. } => {
            Some((
                Action::WorkflowCreate,
                format!("stage:{organization}:{space_id}:{artifact_digest}"),
            ))
        }
        FactoryRequest::PromotionCreate { promotion_id, .. } => {
            Some((Action::AssetPromote, format!("promotion:{promotion_id}")))
        }
        FactoryRequest::QualityRecheck { organization, space_id, artifact_digest, .. } => Some((
            Action::MetricsRead,
            format!("recheck:{organization}:{space_id}:{artifact_digest}"),
        )),
        FactoryRequest::QualityStatus { organization, space_id, artifact_digest, .. } => Some((
            Action::MetricsRead,
            format!("quality-status:{organization}:{space_id}:{artifact_digest}"),
        )),
        FactoryRequest::QualityApprove { approval_id, organization, space_id, .. } => Some((
            Action::ApproveDesignGate,
            format!("approval:{organization}:{space_id}:{approval_id}"),
        )),
        FactoryRequest::ApprovalObjectBind { object_kind, object_id, step_id, organization, space_id, .. } => {
            let step = step_id.as_deref().filter(|s| !s.is_empty());
            let suffix = match step {
                Some(step) => format!("#{step}"),
                None => String::new(),
            };
            Some((
                Action::WorkflowCreate,
                format!(
                    "approval-binding:{organization}:{space_id}:{}:{object_id}{suffix}",
                    object_kind.as_key()
                ),
            ))
        }
        FactoryRequest::ClassificationMarkSet { organization, space_id, artifact_digest, .. } => {
            Some((
                Action::WorkflowAdvance,
                format!("classification:{organization}:{space_id}:{artifact_digest}"),
            ))
        }
        FactoryRequest::CrossDomainApprove { approval_id, .. } => {
            Some((Action::ApproveDesignGate, format!("cross-domain:{approval_id}")))
        }
        FactoryRequest::AssessmentRegister { assessment_id, .. } => {
            Some((Action::ApproveDesignGate, format!("assessment:{assessment_id}")))
        }
        FactoryRequest::TestResultRegister { result_id, .. } => {
            Some((Action::WorkflowCreate, format!("test-result:{result_id}")))
        }
        FactoryRequest::ReleaseQualityGate { evaluation_id, .. } => {
            Some((Action::WorkflowAdvance, format!("evaluation:{evaluation_id}")))
        }
        FactoryRequest::AssuranceScopeConfirm { confirmation_id, .. } => Some((
            Action::ApproveDesignGate,
            format!("assurance-scope:{confirmation_id}"),
        )),
        FactoryRequest::AssuranceMaterialsRegister { materials_id, .. } => {
            Some((Action::WorkflowCreate, format!("assurance-materials:{materials_id}")))
        }
        FactoryRequest::AssuranceCheck { organization, space_id, object_type, artifact_digest } => {
            Some((
                Action::MetricsRead,
                format!("assurance:{organization}:{space_id}:{object_type}:{artifact_digest}"),
            ))
        }
        FactoryRequest::PolicyVersionRegister { policy_id, version, .. } => {
            Some((Action::WorkflowCreate, format!("policy:{policy_id}@{version}")))
        }
        FactoryRequest::PolicyVersionControl { policy_id, version } => {
            Some((Action::ApproveDesignGate, format!("policy:{policy_id}@{version}")))
        }
        FactoryRequest::WorkOrderPin { work_order_id, .. } => {
            Some((Action::WorkflowCreate, format!("work-order-pin:{work_order_id}")))
        }
        FactoryRequest::ReplayAuthorizationRegister { authorization_id, .. } => Some((
            Action::ApproveDesignGate,
            format!("replay-auth:{authorization_id}"),
        )),
        FactoryRequest::PolicyReplay { replay_id, .. } => {
            Some((Action::WorkflowAdvance, format!("policy-replay:{replay_id}")))
        }
        FactoryRequest::AssetRegister(a) => {
            Some((Action::WorkflowAdvance, format!("asset:{}", a.id)))
        }
        FactoryRequest::AssetPromote { id } => Some((Action::AssetPromote, format!("asset:{id}"))),
        FactoryRequest::AssetSearch { .. } => Some((Action::MetricsRead, "asset:search".into())),
        FactoryRequest::AssemblyBuildDeployment { plan, .. }
        | FactoryRequest::AssemblyExecute { plan } => {
            Some((Action::ApproveOpsGate, format!("deploy:{}", plan.app_id)))
        }
        FactoryRequest::TicketOpen { id, .. } => Some((Action::TicketOpen, format!("ticket:{id}"))),
        FactoryRequest::TicketTriage { id, .. } => {
            Some((Action::TicketTriage, format!("ticket:{id}")))
        }
        FactoryRequest::TicketEscalateToWorkflow { ticket_id, .. } => {
            Some((Action::TicketEscalate, format!("ticket:{ticket_id}")))
        }
        FactoryRequest::TicketResolve { id, .. } | FactoryRequest::TicketClose { id } => {
            Some((Action::TicketResolve, format!("ticket:{id}")))
        }
        FactoryRequest::TicketList => Some((Action::MetricsRead, "ticket:list".into())),
        FactoryRequest::PriceEstimate(_)
        | FactoryRequest::EfficiencyReport
        | FactoryRequest::AuditList => Some((Action::MetricsRead, "metrics".into())),
        FactoryRequest::CountersignList => Some((Action::MetricsRead, "countersign:list".into())),
        // GovernanceCheck 是"认证调用方能否执行该动作"的预检：按认证身份裁决并落审计，不走通用 RBAC；
        // ToolProxy 走 SO_PEERCRED PID->AID 防伪校验
        FactoryRequest::GovernanceCheck { .. } | FactoryRequest::ToolProxy(_) => None,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum FactoryError {
    #[error("App Bundle discovery failed: {0}")]
    App(#[from] AppError),
    #[error("App plugin registration failed: {0}")]
    Tool(#[from] ToolError),
    #[error("factory audit failed: {0}")]
    Audit(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AppReloadReport {
    pub loaded_apps: Vec<String>,
    pub loaded_plugins: usize,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum FactoryResponse {
    Ok,
    Spaces(Vec<Space>),
    EffectiveQuota(Quota),
    Budget(BudgetStatus),
    Tools(Vec<ToolPlugin>),
    AppReload(AppReloadReport),
    ToolHealth(Vec<ToolHealthReport>),
    Token { token: String },
    Dispatched {
        aid: Aid,
        effective_quota: Quota,
        resolved_tools: Vec<String>,
    },
    Workflow(WorkItem),
    Workflows(Vec<WorkItem>),
    Asset(AssetRecord),
    Assets(Vec<AssetRecord>),
    ToolProxy(ToolProxyResponse),
    Pricing(PricingEstimate),
    Efficiency(EfficiencySnapshot),
    Audits(Vec<GovernanceAudit>),
    Countersigns(Vec<CountersignRecord>),
    Ticket(Ticket),
    Tickets(Vec<Ticket>),
    Template(WorkflowTemplate),
    Templates(Vec<WorkflowTemplate>),
    TemplateInstance(TemplateInstance),
    TemplateInstances(Vec<TemplateInstance>),
    /// 07.2 事件投递结果：应用/回放（回放返回原结果的现状），released 为前驱就绪后
    /// 按序补投的事件 ID
    EventDelivery {
        status: EventDeliveryStatus,
        instance: TemplateInstance,
        released: Vec<String>,
    },
    /// 07.2 订阅面游标拉取结果（对外事件日志条目；不含 WAL 物理信息）
    EventLog {
        entries: Vec<EventLogEntry>,
        next_cursor: u64,
    },
    /// 07.3 订阅游标确认结果：推进后的保留水位（seq ≤ 水位的已确认事件已裁剪）
    EventRetention {
        watermark: u64,
    },
    /// 06.1 需求集（导入/确认/驳回后的最新记录；重复导入回放原结果）
    Requirement(RequirementSetRecord),
    Requirements(Vec<RequirementSetRecord>),
    /// 06.1 专家报告提交结果：新提交或回放（回放返回原结果的在档记录）+ 该专家槽现状
    RequirementReport {
        status: RequirementReportStatus,
        slot: ReportSlot,
    },
    /// 06.2 里程碑排期结果：装包产物 + 本次回需求池的超量项（显式记录，不静默丢弃）
    MilestoneScheduled {
        milestone: Milestone,
        returned: Vec<PoolEntry>,
    },
    /// 06.2 里程碑查询（迭代/发布基线绑定面）
    Milestones(Vec<Milestone>),
    /// 06.2 文档草案（生成或签发后的最新形态）
    Draft(LinkedDraft),
    /// 06.2 版本计划（生成或派发更新后的最新形态）
    Plan(VersionPlan),
    /// 06.3 变更记录（分析或确认后的最新形态）
    RequirementChange(ChangeRecord),
    /// 06.3 变更记录查询
    RequirementChanges(Vec<ChangeRecord>),
    /// 06.3 外部需求更新投递结果（新修订应用或幂等回放）
    RequirementExternalUpdate(ExternalDelivery),
    /// 06.3 按来源定位查询（该来源的全部需求集/版本与变更状态）
    RequirementSource(Vec<SourceEntry>),
    /// 09.1 标准（登记/受控后的最新记录）
    Standard(StandardRecord),
    /// 09.1 标准查询（非 Admin 按适用范围过滤）
    Standards(Vec<StandardRecord>),
    /// 09.1 条款登记回执
    Clause(Clause),
    /// 09.1 条款签署回执
    StandardsSignoff(ClauseSignoff),
    /// 09.1 冲突裁决记录
    StandardsAdjudication(ConflictAdjudication),
    /// 09.1 逐条适用与豁免清单（每条款：适用标准版本/豁免状态/依据）
    StandardsApplicability(Vec<ClauseApplicability>),
    /// 09.1 438C 导出模板（登记/授权后的最新形态）
    DocTemplate(ExportTemplate),
    /// 09.1 438C 导出物（结构化：模板版本/正文/引用清单/可审计缺项清单）
    Export438c(Gjb438cExport),
    /// 09.1 证据记录登记回执
    Evidence(EvidenceRecord),
    /// 09.1 5000B 证据包：技术资料齐备性报告（六布尔由登记证据推导）+ 参与核查的
    /// 证据记录（登记过的；过期记录一并返回供核对但不计入推导）
    EvidencePackage {
        report: ReadinessReport,
        evidence: Vec<EvidenceRecord>,
    },
    /// 09.2 工具身份登记回执
    ProvenanceTool(ToolIdentity),
    /// 09.2 签名策略（登记/受控后的最新记录）
    SignaturePolicy(SignaturePolicyRecord),
    /// 09.2 制品来源绑定回执 + 本次登记产生的变更记录（可按摘要复核）
    ProvenanceBound {
        binding: ProvenanceBinding,
        changes: Vec<ProvenanceChangeRecord>,
    },
    /// 09.2 验签通过回执
    SignatureVerification(SignatureVerification),
    /// 09.2 签发者撤销/恢复台账回执
    SignerRevocation(SignerRevocationRecord),
    /// 09.2 离线规则库登记回执
    RulePack(RulePack),
    /// 09.2 离线规则库查询（过期标志可见）
    RulePacks(Vec<RulePackStatus>),
    /// 09.2 例外审批回执
    ProvenanceException(ProvenanceException),
    /// 09.2 制品来源准出核查报告（缺项逐项列出；passed 只由核查推导）
    ProvenanceReport(ProvenanceReadinessReport),
    /// 09.3 制品入库登记回执（开发库；受控库/产品库只能经逐级晋升进入）
    StageEntry(StageEntry),
    /// 09.3 逐级晋升结果：晋升台账记录 + 决策时刻重核报告（五项 + 测评结论）
    Promotion {
        record: PromotionRecord,
        report: RecheckReport,
    },
    /// 09.3 晋升/审批重核查询报告（查询时刻重算，不缓存旧判定）
    Recheck(RecheckReport),
    /// 09.3 未评定显示 + 审计导出（未评定/已过期标志 + 晋升与评价历史）
    QualityStatus(QualityStatusExport),
    /// 09.3 审批时刻重核通过后的审批记录 + 重核报告（审批人 = 认证调用方，作者 = 入库登记）
    Approval {
        record: ApprovalRecord,
        report: RecheckReport,
    },
    /// 09.3 审批对象→制品摘要绑定回执（绑定存在时审批决策前强制重核）
    ApprovalBinding(ApprovalBinding),
    /// 09.3 分级标记回执
    Classification(ClassificationMark),
    /// 09.3 跨域授权回执（带期限）
    CrossDomainApproval(CrossDomainApproval),
    /// 09.3 主管方测评结论回执（带期限）
    Assessment(AssessmentRecord),
    /// 09.3 测试结果记录回执（达标只从测试项推导）
    TestResult(TestResultRecord),
    /// 09.3 发布前质量门禁报告（含回写的评价记录）
    ReleaseGate(ReleaseGateReport),
    /// 09.3 分保适用制度与范围确认回执（6.14 前置）
    AssuranceScope(AssuranceScopeConfirmation),
    /// 09.3 分保材料登记回执（审计材料 + 测评材料引用）
    AssuranceMaterials(AssuranceMaterials),
    /// 09.3 分保/分级核查报告（逐项列出）
    Assurance(AssuranceReport),
    /// 09.3 制度版本（登记/受控后的最新记录）
    PolicyVersion(PolicyVersionRecord),
    /// 09.3 工单钉版回执（钉最新受控版本）
    WorkOrderPin(WorkOrderPin),
    /// 09.3 重放授权回执（须指向工单钉死的原版）
    ReplayAuthorization(ReplayAuthorization),
    /// 09.3 旧工单授权重放回执（执行钉死原版；当前最新受控版本并存可见）
    PolicyReplay(PolicyReplayRecord),
    LineLoaded {
        kind: LineKind,
        loaded_plugins: usize,
    },
    Deployment(DeploymentManifest),
    Assembled(AssemblyResult),
    Err {
        code: u16,
        message: String,
    },
    AppResources(Vec<apps::AppResource>),
}

/// 07.1 模板实例节点驱动动作（完成/重试/审批/超时巡检/观测触发/变更重开）
enum TemplateNodeOp<'a> {
    Complete(&'a str),
    Retry(&'a str),
    Approve(&'a str),
    Observe(&'a str),
    Change(&'a str),
    Tick,
}

/// 07.2 事件投递判定给调用方的结果
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EventDeliveryStatus {
    /// 新键：已应用（业务结果与事件同事务落盘）
    Applied,
    /// 同幂等键同摘要：回放原结果（不重复创建业务成果）
    Replayed,
}

/// 06.1 专家报告提交判定给调用方的结果（沿 07.2 `EventDeliveryStatus` 口径）：
/// 新（专家 × 尝试号）已提交（含显式失败记录），或同槽同摘要回放原结果。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RequirementReportStatus {
    Submitted,
    Replayed,
}

/// 入口的第一阶段结果：当场可答，或需要放到锁外执行的慢工作。
pub enum Deferred<E: ToolExecutor> {
    Immediate(FactoryResponse),
    Tool(PreparedCall<E>),
    Health(Vec<ToolPlugin>),
}

pub struct FactoryService<R: RuntimeClient, E: ToolExecutor = LocalToolExecutor> {
    pub spaces: SpaceStore,
    pub workflows: WorkflowStore,
    pub assets: AssetCatalog,
    pub tickets: TicketStore,
    pub budgets: BudgetStore,
    pub audits: Vec<GovernanceAudit>,
    pub audit_log: RotatingAuditLog,
    pub wal: FactoryWal,
    pub actors: ActorDirectory,
    pub tokens: TokenStore,
    pub tokens_path: Option<PathBuf>,
    /// 05.3 身份源文件路径：按每请求重载（fail-closed）与注销联动留审计的依据
    pub actors_path: Option<PathBuf>,
    /// 组织与成员关系表（05.1 读侧管线）：组织绑定、成员可见域与任期过滤
    pub memberships: MembershipStore,
    /// 05.3 成员关系表文件路径：按每请求重载（fail-closed）与岗位变化撤销审计的依据
    pub memberships_path: Option<PathBuf>,
    /// 05.3 撤销水位（WAL/快照侧；恢复备份后先比对它，撤销优先）
    pub revocations: RevocationWatermark,
    /// 05.3 岗位会签台账（WAL/快照侧）
    pub countersigns: CountersignLedger,
    /// 07.1 版本化流程模板注册表（WAL/快照侧）
    pub templates: TemplateStore,
    /// 07.1 模板实例（WAL/快照侧，按实例 ID 保存）
    pub template_instances: BTreeMap<String, TemplateInstance>,
    /// 07.2 已提交事件的对外日志（outbox：事件 + 幂等回执；WAL/快照侧）
    pub events: WorkflowEventLog,
    /// 06.1 需求集存储（需求条目、确认状态与三专家报告槽；WAL/快照侧）
    pub requirements: RequirementStore,
    /// 06.2 规划域（里程碑、需求池回池记录、文档草案与版本计划；WAL/快照侧）
    pub plans: PlanStore,
    /// 06.3 变更域（变更记录与外部更新回执；WAL/快照侧）
    pub changes: ChangeStore,
    /// 09.1 质量证据中心（标准目录、冲突裁决、条款签署、438C 导出与 5000B 证据；
    /// WAL/快照侧）
    pub standards: StandardsStore,
    /// 09.2 制品来源绑定、工具身份、签名策略、验签记录、签发者撤销台账、离线规则库、
    /// 例外审批与变更记录（WAL/快照侧）
    pub provenance: ProvenanceStore,
    /// 09.3 晋升链路与重核、分级与跨域授权、测评结论、测试结果与评价回写、分保范围确认
    /// 与材料、制度版本与工单钉版重放（WAL/快照侧）
    pub promotions: PromotionStore,
    /// 07.2 订阅侧乱序持留（因果前驱未提交的事件；传输层状态，不落盘，
    /// 重启后由上游至少一次重投、apply_once 幂等兜底）
    pending_events: EventHoldQueue,
    pub tools: ToolRegistry,
    pub proxy: ToolProxyEngine<E>,
    pub runtime: Arc<R>,
    pub spaces_root: PathBuf,
    pub proc_dir: PathBuf,
    pub gateway_ledger_path: PathBuf,
    pub tools_dir: PathBuf,
    pub app_registry_path: PathBuf,
    app_resources: Vec<apps::AppResource>,
    pub shared_root: PathBuf,
    pub workspaces_root: PathBuf,
    pub tool_proxy_sock: Option<String>,
    pub worker_bundle_override: Option<String>,
    /// 指向服务自身的弱引用，供阶段退出等待线程回写退出状态
    watcher: Option<Weak<Mutex<FactoryService<R, E>>>>,
    /// 已挂退出等待线程的 aid
    watched: BTreeSet<Aid>,
    /// 已停机的原因；非空时所有请求一律返回 EIO
    halted: Option<String>,
    /// 为真时，退出等待线程在停机后立即结束进程（只有 main.rs 打开）
    exit_on_halt: bool,
    /// 健康探测门闩：同一时刻只允许一个探测在途。它不是服务锁，探测期间控制面照常响应。
    health_gate: Arc<Mutex<()>>,
    /// 正在等健康探测门闩的探测数。
    health_waiters: Arc<AtomicUsize>,
}

// Rewrite only typed workspace fields after WAL replay and durably compact
// before restoring grants. Descriptions, audit records and other paths are opaque.
fn migrate_bundle_workspaces(
    wal: &FactoryWal,
    state: &mut FactoryStateSnapshot,
    root: &Path,
) -> Result<(), String> {
    if !root.ends_with("var/lib/rongos/apps/org.rongos.factory/workspaces") {
        return Ok(());
    }
    let remap = |old: &Path| -> Result<Option<PathBuf>, String> {
        let Ok(relative) = old.strip_prefix(DEFAULT_WORKSPACES_ROOT) else {
            return Ok(None);
        };
        if relative.as_os_str().is_empty()
            || relative.components().any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err("unsafe legacy workspace path".into());
        }
        let path = root.join(relative);
        let canonical = path.canonicalize().map_err(|e| e.to_string())?;
        let base = root.canonicalize().map_err(|e| e.to_string())?;
        if !canonical.is_dir() || canonical == base || !canonical.starts_with(base) {
            return Err("migrated workspace outside application root".into());
        }
        Ok(Some(path))
    };
    let live = live_stage_aids(&state.workflows);
    let count = state.tool_grants.len();
    state.tool_grants.retain(|aid, _| live.contains(aid));
    let mut changed = state.tool_grants.len() != count;
    for item in state.workflows.items.values_mut() {
        if matches!(item.status, WorkItemStatus::Completed | WorkItemStatus::Rejected { .. }) {
            continue;
        }
        if let Some(new) = remap(Path::new(&item.workspace))? {
            item.workspace = new.to_str().ok_or("invalid workspace encoding")?.to_owned();
            changed = true;
        }
    }
    for grant in state.tool_grants.values_mut() {
        if let Some(new) = remap(&grant.workspace)? {
            grant.workspace = new;
            changed = true;
        }
    }
    if changed {
        wal.compact(state).map_err(|e| format!("workspace migration failed: {e}"))?;
    }
    Ok(())
}

impl<R: RuntimeClient + 'static> FactoryService<R, LocalToolExecutor> {
    pub fn new(
        runtime: R,
        state_path: PathBuf,
        tools_dir: PathBuf,
        shared_root: PathBuf,
        workspaces_root: PathBuf,
    ) -> Result<Self, String> {
        let base_dir = state_path
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/rongos/factory"));
        Self::with_executor(
            runtime,
            LocalToolExecutor,
            state_path,
            base_dir.join("audit.jsonl"),
            base_dir.join("spaces"),
            tools_dir,
            shared_root,
            workspaces_root,
        )
    }
}

fn managed_kb() -> bool {
    std::env::var_os("RONGOS_MANAGED_KB").as_deref() == Some(std::ffi::OsStr::new("1"))
}

/// `grant_tools` 的两类失败：校验不过（本次请求不合法，未落盘、不停机）与落盘失败（服务已停机）。
enum GrantFailure {
    Invalid(String),
    Persist(String),
}

/// 仍在跑的阶段 Agent：状态为 `Running`，或 `AwaitingApproval` 且没有记录过该 aid 的退出。
/// 授权恢复（`with_executor`）与等待线程重接（`resume_watchers`）共用这一条判定。
fn live_stage_aids(workflows: &WorkflowStore) -> BTreeSet<Aid> {
    workflows
        .list()
        .into_iter()
        .filter_map(|w| match w.status {
            WorkItemStatus::Running { aid } => Some(aid),
            WorkItemStatus::AwaitingApproval { aid, .. } if !w.last_exit.is_some_and(|e| e.aid == aid) => {
                Some(aid)
            }
            _ => None,
        })
        .collect()
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    pub fn with_executor(
        runtime: R,
        executor: E,
        state_path: PathBuf,
        audit_path: PathBuf,
        spaces_root: PathBuf,
        tools_dir: PathBuf,
        shared_root: PathBuf,
        workspaces_root: PathBuf,
    ) -> Result<Self, String> {
        let wal = FactoryWal::new(state_path, 32);
        let mut recovered = wal.load().map_err(|e| e.to_string())?;
        migrate_bundle_workspaces(&wal, &mut recovered, &workspaces_root)?;
        // 07.3：旧快照（07.2 时代）没有工单因果链索引，从未裁剪条目补齐；
        // 新快照索引已随提交维护，重复重建结果不变（幂等）
        recovered.events.rebuild_last_by_workflow();
        let audit_log = RotatingAuditLog::new(audit_path, DEFAULT_AUDIT_MAX_BYTES);
        let lines = audit_log
            .read_tail(AUDIT_TAIL_LINES)
            .map_err(|e| format!("读取审计日志 {} 失败: {e}", audit_log.path().display()))?;
        let (mut gov, mut tool) = (Vec::new(), Vec::new());
        let mut skipped = 0usize;
        for line in lines {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                skipped += 1;
                continue;
            };
            let kind = v.get("kind").and_then(|k| k.as_str());
            let record = v.get("record").cloned().unwrap_or(serde_json::Value::Null);
            match kind {
                Some("governance") => match serde_json::from_value::<GovernanceAudit>(record) {
                    Ok(r) => gov.push(r),
                    Err(_) => skipped += 1,
                },
                Some("tool_proxy") => match serde_json::from_value::<ToolAuditEntry>(record) {
                    Ok(r) => tool.push(r),
                    Err(_) => skipped += 1,
                },
                // 类型未知（改名、新增或别的写入方）：进不了内存列表，但要计数，不能悄悄丢。
                _ => skipped += 1,
            }
        }
        if skipped > 0 {
            eprintln!("factoryd: 审计日志有 {skipped} 行无法解析或类型未知，已跳过");
        }
        keep_last(&mut gov, AUDIT_MEM_CAP);
        let gateway_ledger_path = std::env::var("RONGOS_GATEWAY_LEDGER")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_GATEWAY_LEDGER_PATH));
        let proc_dir = std::env::var("RONGOS_PROC_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_PROC_DIR));
        let tools = ToolRegistry::load_sources(&tools_dir, managed_kb())
            .map_err(|e| format!("加载工具目录 {} 失败: {e}", tools_dir.display()))?;
        // 恢复工具授权：只认工单——当前阶段 Agent 仍在 Running / AwaitingApproval 且没有已记录的退出。
        // 直接 DispatchTask 的授权与孤儿授权一律作废。
        let live_aids = live_stage_aids(&recovered.workflows);
        let mut proxy = ToolProxyEngine::new(executor);
        proxy.restore_audit(tool);
        let mut dropped = 0usize;
        for (aid, rec) in recovered.tool_grants {
            if live_aids.contains(&aid) {
                proxy.grant(aid, rec.slots, rec.workspace);
            } else {
                dropped += 1;
            }
        }
        if dropped > 0 {
            eprintln!("factoryd: {dropped} 条工具授权不属于在跑的阶段 Agent，重启后作废");
        }
        let tool_proxy_sock = std::env::var("RONGOS_FACTORY_SOCK")
            .ok()
            .filter(|s| !s.is_empty());
        let worker_bundle_override = std::env::var("RONGOS_WORKER_BUNDLE")
            .ok()
            .filter(|s| !s.is_empty());
        let app_registry_path = std::env::var("RONGOS_APP_REGISTRY")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_APP_REGISTRY_PATH));
        for id in budget::departments_without_pool(&recovered.spaces, &recovered.budgets) {
            eprintln!("factoryd: 部门空间 {id} 没有预算池，token 消耗没有总量上限");
        }
        Ok(Self {
            spaces: recovered.spaces,
            workflows: recovered.workflows,
            assets: recovered.assets,
            tickets: recovered.tickets,
            budgets: recovered.budgets,
            audits: gov,
            audit_log,
            wal,
            actors: ActorDirectory::empty(),
            tokens: TokenStore::empty(),
            tokens_path: None,
            actors_path: None,
            memberships: MembershipStore::empty(),
            memberships_path: None,
            revocations: recovered.revocations.clone(),
            countersigns: recovered.countersigns.clone(),
            templates: recovered.templates,
            template_instances: recovered.template_instances,
            events: recovered.events,
            requirements: recovered.requirements,
            plans: recovered.plans,
            changes: recovered.changes,
            standards: recovered.standards,
            provenance: recovered.provenance,
            promotions: recovered.promotions,
            pending_events: EventHoldQueue::default(),
            tools,
            app_registry_path,
            app_resources: Vec::new(),
            proxy,
            runtime: Arc::new(runtime),
            spaces_root,
            proc_dir,
            gateway_ledger_path,
            tools_dir,
            shared_root,
            workspaces_root,
            tool_proxy_sock,
            worker_bundle_override,
            watcher: None,
            watched: BTreeSet::new(),
            halted: None,
            exit_on_halt: false,
            health_gate: Arc::new(Mutex::new(())),
            health_waiters: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// 加载 uid 映射表与令牌表。映射表文件不存在视为空表；令牌表路径为 None 时不加载。
    /// 05.3：路径一并记下，之后每请求按文件重载（注销联动与目录不可用 fail-closed）。
    pub fn with_auth(
        mut self,
        actors_path: &Path,
        tokens_path: Option<&Path>,
    ) -> Result<Self, String> {
        self.actors = ActorDirectory::load(actors_path)?;
        self.actors_path = Some(actors_path.to_path_buf());
        if let Some(p) = tokens_path {
            self.tokens = TokenStore::load(p)?;
            self.tokens_path = Some(p.to_path_buf());
        }
        Ok(self)
    }

    /// 加载组织与成员关系表（05.1 读侧管线）。文件不存在视为空表；
    /// 解析失败或权限不对则启动失败，不降级。
    /// 05.3：加载（启动重载与备份恢复）先比对撤销水位，策略版本不高于水位的记录不生效
    /// 并留 `revoked` 审计；路径记下供每请求重载。
    pub fn with_memberships(mut self, memberships_path: &Path) -> Result<Self, String> {
        let mut loaded = MembershipStore::load(memberships_path)?;
        let dropped = loaded.retain_effective(&self.revocations);
        for record in dropped {
            self.record_revoked_membership(&record)?;
        }
        self.memberships = loaded;
        self.memberships_path = Some(memberships_path.to_path_buf());
        Ok(self)
    }

    /// 成员关系记录的策略版本不高于撤销水位：记录不生效（撤销优先于备份恢复），留 `revoked` 审计。
    fn record_revoked_membership(&mut self, record: &factory_core::membership::MembershipRecord) -> Result<(), String> {
        let audit = GovernanceAudit {
            actor: record.principal.clone(),
            actor_role: None,
            action: Action::MembershipManage,
            target: format!("membership:{}:{}:{}", record.organization, record.space, record.post),
            allowed: false,
            reason: format!(
                "{}: 成员关系策略版本 {} 不高于撤销水位，不生效（撤销优先）: 主体 {} 在空间 {} 的 {} 岗位（组织 {}）",
                AUDIT_LABEL_REVOKED,
                record.policy_version,
                record.principal,
                record.space,
                record.post,
                record.organization
            ),
        };
        if let Err(e) = self.record_audit(audit) {
            return Err(e);
        }
        Ok(())
    }

    /// 05.3 身份源重载（UDS，持锁）：每请求按 actors 文件重新解析对端 uid，
    /// 文件不可用即 fail-closed 拒绝放行；目录里被注销的 uid 留 `revoked` 审计
    /// （原会话下次请求即被拒）。未配置路径（纯内存表）时不重载。
    fn reload_actors_for(&mut self, uid: u32, request: &FactoryRequest) -> Option<FactoryResponse> {
        let Some(path) = self.actors_path.clone() else { return None };
        let (action, target) = required_action(request, &self.workflows)
            .unwrap_or((Action::ToolManage, format!("uid:{uid}")));
        let next = match ActorDirectory::load(&path) {
            Ok(next) => next,
            Err(e) => {
                let msg = format!("身份源不可用，拒绝放行（fail-closed）: {e}");
                if let Err(err) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{uid}"),
                    actor_role: None,
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Some(FactoryResponse::Err { code: abi::EIO, message: err });
                }
                return Some(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
        };
        let current: BTreeSet<u32> = next.entries().into_iter().map(|(u, _, _)| u).collect();
        for (old_uid, name, old_role) in self.actors.entries() {
            if current.contains(&old_uid) {
                continue;
            }
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: name.clone(),
                actor_role: Some(old_role),
                action: Action::MembershipManage,
                target: format!("actor:{name}"),
                allowed: false,
                reason: format!(
                    "{AUDIT_LABEL_REVOKED}: 身份源注销 uid={old_uid} 主体 {name}，原会话拒绝写入"
                ),
            }) {
                return Some(FactoryResponse::Err { code: abi::EIO, message: e });
            }
        }
        self.actors = next;
        None
    }

    /// 05.3 令牌源重载（HTTP，持锁）：每请求按 tokens 文件重新校验 Bearer 令牌，
    /// 文件不可用即 fail-closed 拒绝认证；被删除的令牌留 `revoked` 审计。
    fn reload_tokens(&mut self) -> Result<(), String> {
        let Some(path) = self.tokens_path.clone() else { return Ok(()) };
        let next = match TokenStore::load(&path) {
            Ok(next) => next,
            Err(e) => {
                let msg = format!("令牌身份源不可用，拒绝放行（fail-closed）: {e}");
                if let Err(err) = self.record_audit(GovernanceAudit {
                    actor: "http-anon".into(),
                    actor_role: None,
                    action: Action::TokenManage,
                    target: "http:auth".into(),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Err(err);
                }
                return Err(msg);
            }
        };
        let current: BTreeSet<String> = next.entries().into_iter().map(|(h, _, _)| h).collect();
        for (hash, actor, role) in self.tokens.entries() {
            if current.contains(&hash) {
                continue;
            }
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.clone(),
                actor_role: Some(role),
                action: Action::TokenManage,
                target: format!("token:{hash}"),
                allowed: false,
                reason: format!(
                    "{AUDIT_LABEL_REVOKED}: 令牌已从身份源注销（主体 {actor}），原会话拒绝写入"
                ),
            }) {
                return Err(e);
            }
        }
        self.tokens = next;
        Ok(())
    }

    /// 05.3 成员关系目录重载（持锁，派发层前置）：每请求按文件重载。
    /// - fail-closed：文件损坏、可被组写或不可读都拒绝放行本次请求，不停机、不放宽任期
    ///   （任期判定只看记录与 now，目录不可用不续期）。
    /// - 岗位变化（删除/提前终止）推进撤销水位（WAL-first，只增不减）并留 `revoked` 审计。
    /// - 恢复备份带来的低版本记录经撤销水位过滤不生效并留 `revoked` 审计。
    fn reload_memberships(
        &mut self,
        actor: &str,
        role: ActorRole,
        governed: Option<&(Action, String)>,
    ) -> Option<FactoryResponse> {
        let Some(path) = self.memberships_path.clone() else { return None };
        let now = now_secs();
        let mut loaded = match MembershipStore::load(&path) {
            Ok(store) => store,
            Err(e) => {
                let msg = format!("成员关系目录不可用，拒绝放行（fail-closed）: {e}");
                let (action, target) = governed.cloned().unwrap_or((
                    Action::MembershipManage,
                    format!("membership:{}", path.display()),
                ));
                if let Err(err) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Some(FactoryResponse::Err { code: abi::EIO, message: err });
                }
                return Some(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
        };
        for record in revoked_between(&self.memberships, &loaded, now) {
            let op = FactoryWalOp::RevocationAdvance {
                organization: record.organization.clone(),
                space: record.space.clone(),
                principal: record.principal.clone(),
                post: record.post.clone(),
                revoked_through: record.policy_version,
            };
            let mut snap = self.snapshot();
            if let Err(msg) = snap.apply(&op) {
                let msg = format!("撤销水位记录未通过校验，未落盘: {msg}");
                let (action, target) = governed.cloned().unwrap_or((
                    Action::MembershipManage,
                    format!("membership:{}:{}:{}", record.organization, record.space, record.post),
                ));
                if let Err(err) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Some(FactoryResponse::Err { code: abi::EIO, message: err });
                }
                return Some(FactoryResponse::Err { code: abi::EINVAL, message: msg });
            }
            if let Err(msg) = self.wal_append(snap, &op) {
                return Some(FactoryResponse::Err { code: abi::EIO, message: msg });
            }
            self.revocations.advance(&RevocationKey::of(&record), record.policy_version);
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: record.principal.clone(),
                actor_role: None,
                action: Action::MembershipManage,
                target: format!("membership:{}:{}:{}", record.organization, record.space, record.post),
                allowed: false,
                reason: format!(
                    "{}: 岗位变化撤销成员关系: 主体 {} 在空间 {} 的 {} 岗位（组织 {}）策略版本 {} 及以下不再生效",
                    AUDIT_LABEL_REVOKED,
                    record.principal,
                    record.space,
                    record.post,
                    record.organization,
                    record.policy_version
                ),
            }) {
                return Some(FactoryResponse::Err { code: abi::EIO, message: e });
            }
        }
        for record in loaded.retain_effective(&self.revocations) {
            if let Err(e) = self.record_revoked_membership(&record) {
                return Some(FactoryResponse::Err { code: abi::EIO, message: e });
            }
        }
        self.memberships = loaded;
        None
    }

    /// 让阶段退出等待线程能把退出状态写回本服务。
    /// main 与集成测试在构造 `Arc<Mutex<FactoryService>>` 之后调用一次；不调用时没有等待线程，
    /// 退出状态退化为请求时用 `info` 兜底（底座只保留 10 秒僵尸记录）。
    pub fn attach_watcher(&mut self, svc: &Arc<Mutex<Self>>) {
        self.watcher = Some(Arc::downgrade(svc));
    }

    /// 为阶段 Agent 起一个阻塞等待线程。`wait` 返回后短暂持锁，把退出状态写进工单。
    fn watch_stage_agent(&mut self, id: &str, aid: Aid) {
        let Some(weak) = self.watcher.clone() else { return };
        if !self.watched.insert(aid) {
            return;
        }
        let runtime = self.runtime.clone();
        let id = id.to_string();
        std::thread::spawn(move || {
            let mut attempt = 0u32;
            let result = loop {
                match runtime.wait(aid) {
                    Ok(st) => break Ok(st),
                    Err(msg) if wait_error_is_transient(&msg) && attempt < WAIT_RETRY_MAX => {
                        attempt += 1;
                        let delay = (WAIT_RETRY_BASE_MS << (attempt - 1).min(5)).min(WAIT_RETRY_CAP_MS);
                        // 服务已经销毁：不再重试。
                        if weak.upgrade().is_none() {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(delay));
                    }
                    Err(msg) => break Err(msg),
                }
            };
            let Some(svc) = weak.upgrade() else { return };
            let mut g = svc.lock().unwrap();
            match result {
                Ok(st) => {
                    let halted = g.record_stage_exit(&id, aid, st).is_err();
                    if halted && g.exit_on_halt {
                        eprintln!("factoryd: 持久化失败，退出等待线程结束进程");
                        std::process::exit(1);
                    }
                }
                Err(msg) => {
                    eprintln!("factoryd: 阶段 Agent aid={aid} 的退出等待结束: {msg}");
                    g.watched.remove(&aid);
                }
            }
        });
    }

    /// 重启后给仍在跑的阶段 Agent 重新起退出等待线程。
    /// 判定与授权恢复共用 `live_stage_aids`；`watched` 集合保证不重复挂。
    pub fn resume_watchers(&mut self) {
        let live = live_stage_aids(&self.workflows);
        let pending: Vec<(String, Aid)> = self
            .workflows
            .list()
            .into_iter()
            .filter_map(|w| {
                let aid = match w.status {
                    WorkItemStatus::Running { aid } | WorkItemStatus::AwaitingApproval { aid, .. } => aid,
                    _ => return None,
                };
                live.contains(&aid).then(|| (w.id.clone(), aid))
            })
            .collect();
        for (id, aid) in pending {
            self.watch_stage_agent(&id, aid);
        }
    }

    /// 把退出状态记到工单并写 WAL。只认当前阶段的 aid；aid 对不上、状态已终结或已有记录时丢弃。
    /// 已停机时什么都不写并返回 `Ok(())`；WAL 写失败返回 `Err`（服务已停机）。
    fn record_stage_exit(&mut self, id: &str, aid: Aid, st: ExitStatus) -> Result<(), String> {
        self.watched.remove(&aid);
        // 已停机：不再写任何东西。停机那次请求的内存变更没有落盘，不能被后来的写入带进快照。
        if self.is_halted() {
            return Ok(());
        }
        let Some(w) = self.workflows.get(id) else { return Ok(()) };
        let current = match w.status {
            WorkItemStatus::Running { aid: cur } | WorkItemStatus::AwaitingApproval { aid: cur, .. } => cur,
            _ => return Ok(()),
        };
        if current != aid || w.last_exit.is_some_and(|e| e.aid == aid) {
            return Ok(());
        }
        let exit = AgentExit { aid, code: st.code, signal: st.signal, reason: st.reason };
        if let Some(item) = self.workflows.get_mut(id) {
            item.last_exit = Some(exit);
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordExit {
            id: id.to_string(),
            exit: Some(exit),
        }) {
            return Err(msg);
        }
        Ok(())
    }

    /// 当前阶段 Agent 的状态：优先读已记录的退出状态，其次问底座。
    fn stage_outcome(&mut self, id: &str, aid: Aid) -> Result<StageOutcome, String> {
        if let Some(ex) = self.workflows.get(id).and_then(|w| w.last_exit) {
            if ex.aid == aid {
                return Ok(StageOutcome::Exited(ex));
            }
        }
        match self.runtime.info(aid) {
            Ok(info) => match info.state {
                abi::AgentState::Zombie => match info.exit {
                    Some(st) => {
                        self.record_stage_exit(id, aid, st)?;
                        match self.workflows.get(id).and_then(|w| w.last_exit) {
                            Some(ex) if ex.aid == aid => Ok(StageOutcome::Exited(ex)),
                            _ => Ok(StageOutcome::Unknown),
                        }
                    }
                    None => Ok(StageOutcome::Unknown),
                },
                abi::AgentState::Suspended { deep: true } => Ok(StageOutcome::Suspended),
                _ => {
                    self.watch_stage_agent(id, aid);
                    Ok(StageOutcome::Running)
                }
            },
            Err(_) => Ok(StageOutcome::Unknown),
        }
    }

    fn snapshot(&self) -> FactoryStateSnapshot {
        FactoryStateSnapshot {
            spaces: self.spaces.clone(),
            workflows: self.workflows.clone(),
            assets: self.assets.clone(),
            tickets: self.tickets.clone(),
            budgets: self.budgets.clone(),
            tool_grants: self
                .proxy
                .grants
                .iter()
                .map(|(aid, g)| {
                    (*aid, ToolGrantRecord { slots: g.slots.iter().cloned().collect(), workspace: g.workspace.clone() })
                })
                .collect(),
            compaction_id: None,
            countersigns: self.countersigns.clone(),
            revocations: self.revocations.clone(),
            templates: self.templates.clone(),
            template_instances: self.template_instances.clone(),
            events: self.events.clone(),
            requirements: self.requirements.clone(),
            plans: self.plans.clone(),
            changes: self.changes.clone(),
            standards: self.standards.clone(),
            provenance: self.provenance.clone(),
            promotions: self.promotions.clone(),
        }
    }

    /// 打开“停机即退出”：退出等待线程没有客户端可答，停机后直接结束进程。
    pub fn arm_fail_stop(&mut self) {
        self.exit_on_halt = true;
    }

    pub fn is_halted(&self) -> bool {
        self.halted.is_some()
    }

    /// 持久化失败后的统一入口：记录原因并拒绝后续所有请求。
    fn halt(&mut self, msg: String) -> String {
        eprintln!("factoryd: {msg}；服务停止接受请求");
        self.halted = Some(msg.clone());
        msg
    }

    fn persist_wal(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        let snap = self.snapshot();
        if let Err(msg) = self.wal_append(snap, op) {
            return Err(msg);
        }
        Ok(())
    }

    /// 把一条记录写进 WAL。`snap` 必须已经包含这条记录：调用点要么先改内存再落盘，
    /// 要么像 `grant_tools` / `revoke_tools` 那样先在副本上算出落盘后的状态。
    fn wal_append(&mut self, snap: FactoryStateSnapshot, op: &FactoryWalOp) -> Result<(), String> {
        match self.wal.append(&snap, op) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.halt(format!("WAL 持久化失败: {e}"))),
        }
    }

    /// 授予工具槽位：先落 WAL，再改内存。传给 WAL 的快照先在副本上重放这条授权——
    /// `append` 要求快照已含本次记录，否则触发压缩的那条授权会丢。
    /// 重放走的是与重启后重放相同的校验；被拒时不写任何东西、内存也不变，只让本次请求失败
    /// （校验失败不是落盘失败，不停机）。
    fn grant_tools(
        &mut self,
        aid: Aid,
        slots: Vec<String>,
        workspace: PathBuf,
        bound: BTreeMap<String, ToolPlugin>,
        bound_metadata: BTreeMap<String, AppPluginMetadata>,
    ) -> Result<(), GrantFailure> {
        let op = FactoryWalOp::ToolGrant { aid, slots: slots.clone(), workspace: workspace.clone() };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return Err(GrantFailure::Invalid(format!("工具授权记录未通过校验，未落盘: {msg}")));
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return Err(GrantFailure::Persist(msg));
        }
        self.proxy
            .grant_bound_with_metadata(aid, slots, workspace, bound, bound_metadata);
        Ok(())
    }

    /// 撤销工具槽位：先落 WAL，再改内存。
    fn revoke_tools(&mut self, aid: Aid) -> Result<(), String> {
        let mut snap = self.snapshot();
        snap.tool_grants.remove(&aid);
        if let Err(msg) = self.wal_append(snap, &FactoryWalOp::ToolRevoke { aid }) {
            return Err(msg);
        }
        self.proxy.revoke(aid);
        Ok(())
    }

    fn record_audit(&mut self, rec: GovernanceAudit) -> Result<(), String> {
        if let Err(e) = self.audit_log.append("governance", &rec) {
            let unpersisted = serde_json::to_string(&rec).unwrap_or_default();
            return Err(self.halt(format!("审计写入失败: {e}；未落盘记录: {unpersisted}")));
        }
        self.audits.push(rec);
        keep_last(&mut self.audits, AUDIT_MEM_CAP);
        Ok(())
    }

    pub fn efficiency_snapshot(&self) -> EfficiencySnapshot {
        let space_tokens = read_gateway_space_tokens(&self.gateway_ledger_path);
        compute_efficiency(&self.spaces, &self.workflows, &self.assets, &self.tickets, space_tokens)
    }

    /// UDS 入口的第一阶段（持锁）：停机检查、身份与防伪、授权审计、并发上限与七步校验。
    /// 慢工作以 `Deferred::Tool` / `Deferred::Health` 返回，由调用方在锁外完成。
    pub fn begin_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> Deferred<E> {
        if let Some(msg) = &self.halted {
            return Deferred::Immediate(FactoryResponse::Err {
                code: abi::EIO,
                message: format!("服务已停机: {msg}"),
            });
        }
        if let FactoryRequest::ToolProxy(preq) = request {
            let claimed_aid = match &preq {
                ToolProxyRequest::ListTools { aid } | ToolProxyRequest::Invoke { aid, .. } => *aid,
            };
            let Some(pid) = caller.pid else {
                let msg = "无法取得对端 pid，Tool Proxy 拒绝".to_string();
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            };
            if !cred::verify_pid_owns_aid(&self.proc_dir, pid, claimed_aid) {
                let msg = format!("SO_PEERCRED 防伪拦截: pid={pid} 冒充 aid={claimed_aid}");
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("pid:{pid}"),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
            return self.begin_tool_proxy(preq);
        }
        if let Some(denied) = self.reload_actors_for(caller.uid, &request) {
            return Deferred::Immediate(denied);
        }
        match self.actors.resolve(caller.uid) {
            Some((actor, role)) => self.begin_as(&actor, role, request),
            None => {
                let (action, target) = required_action(&request, &self.workflows)
                    .unwrap_or((Action::ToolManage, "control".into()));
                let msg = format!("未登记的 uid={} 无权访问控制面", caller.uid);
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg })
            }
        }
    }

    /// HTTP 入口的第一阶段（持锁）。认证失败返回 `Err`，由调用方映射为 401（审计写失败导致停机时为 503）。
    pub fn begin_http(
        &mut self,
        authorization: Option<&str>,
        request: FactoryRequest,
    ) -> Result<Deferred<E>, String> {
        if let Some(msg) = &self.halted {
            return Ok(Deferred::Immediate(FactoryResponse::Err {
                code: abi::EIO,
                message: format!("服务已停机: {msg}"),
            }));
        }
        let (actor, role) = self.authenticate_http(authorization)?;
        Ok(self.begin_as(&actor, role, request))
    }

    /// HTTP 入口：`authorization` 是完整的 `Authorization` 头。锁内包装，签名与对外行为不变。
    pub fn handle_http(
        &mut self,
        authorization: Option<&str>,
        request: FactoryRequest,
    ) -> Result<FactoryResponse, String> {
        let deferred = self.begin_http(authorization, request)?;
        Ok(self.finish_locked(deferred))
    }

    /// 校验 `Bearer <令牌>`。失败时落一条审计并返回原因。
    pub fn snapshot_assets(&self) -> Vec<AssetRecord> {
        self.assets.assets.values().cloned().collect()
    }

    pub fn authenticate_http(
        &mut self,
        authorization: Option<&str>,
    ) -> Result<(String, ActorRole), String> {
        if let Some(msg) = &self.halted {
            return Err(format!("服务已停机: {msg}"));
        }
        self.reload_tokens()?;
        let token = authorization
            .and_then(|h| h.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, rest)| rest.trim())
            .filter(|t| !t.is_empty());
        let found = token.and_then(|t| self.tokens.verify(t));
        match found {
            Some(identity) => Ok(identity),
            None => {
                let msg = "缺少或无效的 Bearer 令牌".to_string();
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: "http-anon".into(),
                    actor_role: None,
                    action: Action::MetricsRead,
                    target: "http:auth".into(),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Err(e);
                }
                Err(msg)
            }
        }
    }

    /// 第二阶段（持锁）：RBAC 授权与两条治理审计，然后按请求分流。
    pub fn begin_as(&mut self, actor: &str, role: ActorRole, request: FactoryRequest) -> Deferred<E> {
        let governed = required_action(&request, &self.workflows);
        // 05.3 成员关系目录每请求重载（fail-closed）；目录不可用或记录被撤权的本次请求一律拒绝
        if let Some(denied) = self.reload_memberships(actor, role, governed.as_ref()) {
            return Deferred::Immediate(denied);
        }
        if let Some((action, target)) = governed {
            if let Err(msg) = authorize(role, action) {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
            // 05.2 空间强制（服务派发层单点，HTTP/UDS/Portal 共用）：角色层放行后，
            // 再校验对象存在性与成员可见性；门禁审批另做独立签署强制。
            // 拒绝沿用同一条 GovernanceAudit 审计路径，reason 说明缺哪层。
            if let Some((code, message, scope_target)) =
                self.enforce_request_scope(actor, role, &request)
            {
                if code == abi::EPERM {
                    if let Err(e) = self.record_audit(GovernanceAudit {
                        actor: actor.into(),
                        actor_role: Some(role),
                        action,
                        target: scope_target,
                        allowed: false,
                        reason: message.clone(),
                    }) {
                        return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                    }
                }
                return Deferred::Immediate(FactoryResponse::Err { code, message });
            }
            // 09.3 审批时刻重核（I-1）：已绑定制品摘要的审批对象（05 工单门禁 / 07 模板
            // 审批节点）在审批决策前按同一 `recheck` 在决策时刻重算（批准人 = 认证调用方，
            // 作者 = 入库登记）；非 Passed 拒绝审批并落否认审计。未绑定的审批对象沿用既有语义。
            if let Some(denied) = self.quality_approval_recheck(actor, role, action, &request) {
                return Deferred::Immediate(denied);
            }
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action,
                target,
                allowed: true,
                reason: "ok".into(),
            }) {
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
            }
        }
        match request {
            FactoryRequest::ToolHealthCheck => {
                Deferred::Health(self.tools.list().into_iter().cloned().collect())
            }
            FactoryRequest::ToolProxy(_) => Deferred::Immediate(FactoryResponse::Err {
                code: abi::EPERM,
                message: "Tool Proxy 只能经 UDS 调用".into(),
            }),
            other => Deferred::Immediate(self.dispatch_inner(other, actor, role)),
        }
    }

    /// 05.2 请求路径空间强制：对带空间目标的请求做三重校验中的成员与对象两层
    /// （角色层已由 `required_action` + `authorize` 完成）。返回 `Some((code, message, target))`
    /// 表示拒绝：对象缺失是 `ESRCH`，成员/签署不满足是 `EPERM`，目录漂移显式 `EINVAL`；
    /// `target` 是带对象标识的审计目标（供成员/签署层拒绝落审计，比 `required_action`
    /// 的通用读目标更具体）。Admin（root 是系统管理员而非成员关系主体）不受成员层约束；
    /// 未挂组织的空间树不在多组织隔离模型内，沿用既有 RBAC。
    fn enforce_request_scope(
        &self,
        actor: &str,
        role: ActorRole,
        req: &FactoryRequest,
    ) -> Option<(u16, String, String)> {
        if role == ActorRole::Admin {
            return None;
        }
        let now = now_secs();
        match req {
            // 直接点名空间的读写：空间即对象
            FactoryRequest::SpaceEffectiveQuota { space_id }
            | FactoryRequest::SpaceBudget { space_id, .. }
            | FactoryRequest::DispatchTask { space_id, .. }
            | FactoryRequest::WorkflowCreate { space_id, .. }
            | FactoryRequest::TicketOpen { space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("space:{space_id}"))),
            // 工单（五态）：先反查工单，再反查其空间
            FactoryRequest::WorkflowGet { id }
            | FactoryRequest::WorkflowAdvance { id, .. }
            | FactoryRequest::WorkflowPauseForGate { id, .. }
            | FactoryRequest::WorkflowRejectGate { id, .. }
            | FactoryRequest::WorkflowRetryStage { id } => {
                let Some(w) = self.workflows.get(id) else {
                    return Some((abi::ESRCH, format!("工单不存在: {id}"), format!("workflow:{id}")));
                };
                self.scope_check_space(actor, &w.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("workflow:{id}")))
            }
            // 07.1 模板注册：模板自带空间，直接做成员与对象两层校验
            FactoryRequest::TemplateRegister(t) => self
                .scope_check_space(actor, &t.space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("template:{}@{}", t.id, t.version))),
            // 07.1 模板实例：创建按模板空间，节点驱动按实例空间；审批另做独立签署强制
            FactoryRequest::TemplateInstanceStart { instance_id, template_id, version } => {
                let Some(t) = self.templates.get(template_id, version) else {
                    return Some((
                        abi::ESRCH,
                        format!("流程模板不存在: {template_id}@{version}"),
                        format!("instance:{instance_id}"),
                    ));
                };
                self.scope_check_space(actor, &t.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("instance:{instance_id}")))
            }
            FactoryRequest::TemplateNodeComplete { instance_id, .. }
            | FactoryRequest::TemplateNodeRetry { instance_id, .. }
            | FactoryRequest::TemplateNodeObserve { instance_id, .. }
            | FactoryRequest::TemplateNodeChange { instance_id, .. }
            | FactoryRequest::TemplateInstanceTick { instance_id } => {
                let Some(inst) = self.template_instances.get(instance_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("模板实例不存在: {instance_id}"),
                        format!("instance:{instance_id}"),
                    ));
                };
                self.scope_check_space(actor, &inst.template.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("instance:{instance_id}")))
            }
            FactoryRequest::TemplateNodeApprove { instance_id, step_id } => {
                let Some(inst) = self.template_instances.get(instance_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("模板实例不存在: {instance_id}"),
                        format!("instance:{instance_id}#{step_id}"),
                    ));
                };
                let denial = self
                    .scope_check_space(actor, &inst.template.space_id, now)
                    .err()
                    .or_else(|| {
                        self.scope_check_independent_signoff(actor, &inst.template.space_id, &inst.author, now)
                            .err()
                    });
                denial.map(|(code, message)| (code, message, format!("instance:{instance_id}#{step_id}")))
            }
            // 07.2 事件投递：按事件工单（实例）反查空间做成员层校验；
            // 摘要由本端规范化，不采信事件自带的组织/空间
            FactoryRequest::WorkflowEventDeliver { workflow_id, .. } => {
                let Some(inst) = self.template_instances.get(workflow_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("模板实例不存在: {workflow_id}"),
                        format!("event-workflow:{workflow_id}"),
                    ));
                };
                self.scope_check_space(actor, &inst.template.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("event-workflow:{workflow_id}")))
            }
            // 06.1/06.2 需求工作台：导入按自带空间做成员与对象两层校验；
            // 条目确认/报告提交/报告驳回/裁决/冻结/草案按需求集记录反查空间（组织一致性
            // 在派发层校验）；里程碑排期同理按需求集反查；版本计划与派发更新按计划/
            // 里程碑反查空间（组织一致性在派发层校验）；查询类（列表）在派发层过滤
            FactoryRequest::RequirementImport { organization, set_id, rev, space_id, .. }
            | FactoryRequest::RequirementExternalUpdate { organization, set_id, rev, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("requirement:{organization}@{set_id}:{rev}"))),
            FactoryRequest::RequirementItemConfirm { organization, set_id, rev, .. }
            | FactoryRequest::RequirementReportSubmit { organization, set_id, rev, .. }
            | FactoryRequest::RequirementReportReject { organization, set_id, rev, .. }
            | FactoryRequest::RequirementAdjudicate { organization, set_id, rev, .. }
            | FactoryRequest::RequirementFreeze { organization, set_id, rev }
            | FactoryRequest::MilestoneSchedule { organization, set_id, rev, .. }
            | FactoryRequest::RequirementDraftGenerate { organization, set_id, rev }
            | FactoryRequest::RequirementDraftIssue { organization, set_id, rev, .. } => {
                let Some(record) = self.requirements.get(organization, set_id, *rev) else {
                    return Some((
                        abi::ESRCH,
                        format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
                        format!("requirement:{organization}@{set_id}:{rev}"),
                    ));
                };
                self.scope_check_space(actor, &record.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("requirement:{organization}@{set_id}:{rev}")))
            }
            // 06.3 变更分析/确认会读取并可能撤销上一版（prev）所在空间的批准态：
            // 除新版本所在空间外，调用方还须对谱系上一版所在空间可见（F-1）
            FactoryRequest::RequirementChangeAnalyze { organization, set_id, rev, .. }
            | FactoryRequest::RequirementChangeConfirm { organization, set_id, rev } => {
                let Some(record) = self.requirements.get(organization, set_id, *rev) else {
                    return Some((
                        abi::ESRCH,
                        format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
                        format!("requirement:{organization}@{set_id}:{rev}"),
                    ));
                };
                let prev = self
                    .requirements
                    .list()
                    .into_iter()
                    .filter(|r| r.organization == *organization && r.set_id == *set_id && r.rev < *rev)
                    .max_by_key(|r| r.rev);
                let denial = self
                    .scope_check_space(actor, &record.space_id, now)
                    .err()
                    .or_else(|| match prev {
                        Some(p) if p.space_id != record.space_id => {
                            self.scope_check_space(actor, &p.space_id, now).err()
                        }
                        _ => None,
                    });
                denial.map(|(code, message)| (code, message, format!("requirement:{organization}@{set_id}:{rev}")))
            }
            FactoryRequest::RequirementVersionPlan { milestone_id, plan_id, .. } => {
                let Some(milestone) = self.plans.milestones.get(milestone_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("里程碑不存在: {milestone_id}"),
                        format!("plan:{plan_id}"),
                    ));
                };
                self.scope_check_space(actor, &milestone.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("plan:{plan_id}")))
            }
            FactoryRequest::RequirementDispatchUpdate { plan_id, .. } => {
                let Some(plan) = self.plans.plans.get(plan_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("版本计划不存在: {plan_id}"),
                        format!("plan:{plan_id}"),
                    ));
                };
                self.scope_check_space(actor, &plan.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("plan:{plan_id}")))
            }
            // 09.1 质量证据中心：带空间的请求（证据登记/导出/证据包/适用清单）按空间
            // 做成员层校验；标准/条款/裁决/签署按其引用标准的适用范围空间校验（范围
            // 不含空间的组织级标准不在成员隔离模型内，沿用既有 RBAC——与无空间归属
            // 的存量资产同口径）；438C 模板是工厂级对象（同 ToolRegister 口径，仅
            // RBAC 约束）；查询类在派发层过滤
            FactoryRequest::EvidenceRegister { record_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("evidence:{record_id}"))),
            FactoryRequest::Gjb438cExportCreate { export_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("export438c:{export_id}"))),
            FactoryRequest::Gjb5000bPackage { organization, space_id, object_type, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (code, message, format!("readiness:{organization}:{space_id}:{object_type}"))
                }),
            FactoryRequest::StandardsApplicability { organization, space_id, object_type } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (
                        code,
                        message,
                        format!("standards:applicability:{organization}:{space_id}:{object_type}"),
                    )
                }),
            // 09.2 制品来源：带空间的请求（绑定登记/验签/例外审批/准出核查）按空间做
            // 成员层校验；工具身份、签名策略、签发者撤销台账与离线规则库是工厂级对象
            // （同 ToolRegister / 438C 模板口径，仅 RBAC 约束）；规则库查询在派发层
            // 走 list_scope
            FactoryRequest::ProvenanceBindingRegister { binding_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("provenance:{binding_id}"))),
            FactoryRequest::ProvenanceSignatureVerify { verification_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("signature:{verification_id}"))),
            FactoryRequest::ProvenanceExceptionRegister { exception_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("provenance-exception:{exception_id}"))),
            FactoryRequest::ProvenanceReleaseGate { organization, space_id, artifact_digest, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (
                        code,
                        message,
                        format!("release:{organization}:{space_id}:{artifact_digest}"),
                    )
                }),
            // 09.2 签发者撤销/恢复台账是按组织记的：非 Admin 主体须对目标组织至少
            // 可见一个空间（组织授权）；在 A 组织无可见域的主体不得撤销/恢复 B 组织
            // 的签发者
            FactoryRequest::ProvenanceSignerRevoke { organization, signer, .. }
            | FactoryRequest::ProvenanceSignerReinstate { organization, signer, .. } => {
                match self.memberships.visible_spaces(&self.spaces, actor, organization, now) {
                    Ok(visible) if !visible.is_empty() => None,
                    Ok(_) => Some((
                        abi::EPERM,
                        format!(
                            "成员拦截({AUDIT_LABEL_SELF_OR_FOREIGN}): 主体 {actor} 在组织 {organization} 无可见空间，无权撤销/恢复签发者 {signer}"
                        ),
                        format!("signer:{organization}:{signer}"),
                    )),
                    Err(e) => Some((
                        abi::EINVAL,
                        format!("成员关系表与空间目录漂移: {e}"),
                        format!("signer:{organization}:{signer}"),
                    )),
                }
            }
            // 09.3 质量证据：带空间的请求按空间做成员层校验（晋升/重核带的跨空间目标
            // 也须在调用方可见域内）；制度版本登记与受控是工厂级对象（同 438C 模板/
            // 规则库口径，仅 RBAC 约束）；重放授权与旧工单重放按工单钉版反查空间
            FactoryRequest::PromotionStageRegister { organization, space_id, artifact_digest, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (code, message, format!("stage:{organization}:{space_id}:{artifact_digest}"))
                }),
            FactoryRequest::PromotionCreate { promotion_id, space_id, target_space_id, .. } => {
                let denial = self.scope_check_space(actor, space_id, now).err().or_else(|| match target_space_id.as_deref() {
                    Some(target) if !target.is_empty() && target != space_id => {
                        self.scope_check_space(actor, target, now).err()
                    }
                    _ => None,
                });
                denial.map(|(code, message)| (code, message, format!("promotion:{promotion_id}")))
            }
            FactoryRequest::QualityRecheck { organization, space_id, target_space_id, artifact_digest, .. } => {
                let denial = self.scope_check_space(actor, space_id, now).err().or_else(|| match target_space_id.as_deref() {
                    Some(target) if !target.is_empty() && target != space_id => {
                        self.scope_check_space(actor, target, now).err()
                    }
                    _ => None,
                });
                denial.map(|(code, message)| {
                    (code, message, format!("recheck:{organization}:{space_id}:{artifact_digest}"))
                })
            }
            FactoryRequest::QualityStatus { organization, space_id, artifact_digest, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (code, message, format!("quality-status:{organization}:{space_id}:{artifact_digest}"))
                }),
            FactoryRequest::QualityApprove { approval_id, organization, space_id, target_space_id, .. } => {
                let denial = self.scope_check_space(actor, space_id, now).err().or_else(|| {
                    match target_space_id.as_deref() {
                        Some(target) if !target.is_empty() && target != space_id => {
                            self.scope_check_space(actor, target, now).err()
                        }
                        _ => None,
                    }
                });
                denial.map(|(code, message)| {
                    (code, message, format!("approval:{organization}:{space_id}:{approval_id}"))
                })
            }
            FactoryRequest::ApprovalObjectBind { object_kind, object_id, step_id, organization, space_id, .. } => {
                let step = step_id.as_deref().filter(|s| !s.is_empty());
                let target = format!(
                    "approval-binding:{organization}:{space_id}:{}:{object_id}{}",
                    object_kind.as_key(),
                    match step {
                        Some(step) => format!("#{step}"),
                        None => String::new(),
                    }
                );
                let object_space = match object_kind {
                    ApprovalObjectKind::WorkflowGate => {
                        self.workflows.get(object_id).map(|w| w.space_id.clone())
                    }
                    ApprovalObjectKind::TemplateNode => self
                        .template_instances
                        .get(object_id)
                        .map(|i| i.template.space_id.clone()),
                };
                let Some(object_space) = object_space else {
                    return Some((
                        abi::ESRCH,
                        format!("审批对象不存在: {} {object_id}", object_kind.as_label()),
                        target,
                    ));
                };
                if object_space != *space_id {
                    return Some((
                        abi::EINVAL,
                        format!("审批对象所属空间 {object_space} 与声明空间 {space_id} 不一致"),
                        target,
                    ));
                }
                self.scope_check_space(actor, space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, target))
            }
            FactoryRequest::ClassificationMarkSet { organization, space_id, artifact_digest, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (code, message, format!("classification:{organization}:{space_id}:{artifact_digest}"))
                }),
            FactoryRequest::CrossDomainApprove { approval_id, space_id, from_space_id, .. } => {
                let denial = self.scope_check_space(actor, space_id, now).err().or_else(|| match from_space_id.as_deref() {
                    Some(from) if !from.is_empty() && from != space_id => self.scope_check_space(actor, from, now).err(),
                    _ => None,
                });
                denial.map(|(code, message)| (code, message, format!("cross-domain:{approval_id}")))
            }
            FactoryRequest::AssessmentRegister { assessment_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("assessment:{assessment_id}"))),
            FactoryRequest::TestResultRegister { result_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("test-result:{result_id}"))),
            FactoryRequest::ReleaseQualityGate { evaluation_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("evaluation:{evaluation_id}"))),
            FactoryRequest::AssuranceScopeConfirm { confirmation_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("assurance-scope:{confirmation_id}"))),
            FactoryRequest::AssuranceMaterialsRegister { materials_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("assurance-materials:{materials_id}"))),
            FactoryRequest::AssuranceCheck { organization, space_id, object_type, artifact_digest } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| {
                    (code, message, format!("assurance:{organization}:{space_id}:{object_type}:{artifact_digest}"))
                }),
            FactoryRequest::WorkOrderPin { work_order_id, space_id, .. } => self
                .scope_check_space(actor, space_id, now)
                .err()
                .map(|(code, message)| (code, message, format!("work-order-pin:{work_order_id}"))),
            FactoryRequest::ReplayAuthorizationRegister { authorization_id, work_order_id, .. } => {
                let Some(pin) = self.promotions.work_order_pins.get(work_order_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("工单钉版不存在: {work_order_id}"),
                        format!("replay-auth:{authorization_id}"),
                    ));
                };
                self.scope_check_space(actor, &pin.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("replay-auth:{authorization_id}")))
            }
            FactoryRequest::PolicyReplay { replay_id, work_order_id } => {
                let Some(pin) = self.promotions.work_order_pins.get(work_order_id) else {
                    return Some((
                        abi::ESRCH,
                        format!("工单钉版不存在: {work_order_id}"),
                        format!("policy-replay:{replay_id}"),
                    ));
                };
                self.scope_check_space(actor, &pin.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("policy-replay:{replay_id}")))
            }
            FactoryRequest::StandardsRegister { spaces, .. } => {
                self.scope_check_standard_spaces(actor, spaces, now)
            }
            FactoryRequest::StandardsControl { standard_id, version } => {
                let spaces = self
                    .standards
                    .standards
                    .get(&StandardsStore::key(standard_id, version))
                    .map(|s| s.scope.spaces.clone())
                    .unwrap_or_default();
                self.scope_check_standard_spaces(actor, &spaces, now)
            }
            FactoryRequest::StandardsClauseRegister { standard_id, standard_version, .. } => {
                let spaces = self
                    .standards
                    .standards
                    .get(&StandardsStore::key(standard_id, standard_version))
                    .map(|s| s.scope.spaces.clone())
                    .unwrap_or_default();
                self.scope_check_standard_spaces(actor, &spaces, now)
            }
            FactoryRequest::StandardsClauseSignoff { clause_id, .. } => {
                let spaces = self.standard_spaces_of_clause(clause_id);
                self.scope_check_standard_spaces(actor, &spaces, now)
            }
            FactoryRequest::StandardsAdjudicate { left, right, .. } => {
                // 裁决对的两条条款各自所属标准的适用范围都须在调用方可见域内：范围重叠
                // 只说明两个标准共享某个空间，不能推出「看得见 left 的某个空间 ⇒ 看得见
                // right 的空间」。按 core 的同一规范化逐条校验，任一条不可见即拒绝，结果
                // 与调用方给的参数顺序无关；未知条款的适用范围为空，按既有口径放行，由
                // core 校验报 EINVAL（不引入新的错误次序）。
                let (left, right) = normalized_conflict_pair(left, right);
                self.scope_check_standard_spaces(actor, &self.standard_spaces_of_clause(left), now)
                    .or_else(|| {
                        self.scope_check_standard_spaces(actor, &self.standard_spaces_of_clause(right), now)
                    })
            }
            // 门禁审批：成员校验之后再做独立签署强制（9.01）
            FactoryRequest::WorkflowApproveGate { id } => {
                let Some(w) = self.workflows.get(id) else {
                    return Some((abi::ESRCH, format!("工单不存在: {id}"), format!("gate:{id}")));
                };
                let denial = self
                    .scope_check_space(actor, &w.space_id, now)
                    .err()
                    .or_else(|| {
                        self.scope_check_independent_signoff(actor, &w.space_id, &w.author, now)
                            .err()
                    });
                denial.map(|(code, message)| (code, message, format!("gate:{id}")))
            }
            // 运行工单：先反查工单，再反查其空间
            FactoryRequest::TicketTriage { id, .. }
            | FactoryRequest::TicketResolve { id, .. }
            | FactoryRequest::TicketClose { id }
            | FactoryRequest::TicketEscalateToWorkflow { ticket_id: id, .. } => {
                let Some(t) = self.tickets.tickets.get(id) else {
                    return Some((abi::ESRCH, format!("运行工单不存在: {id}"), format!("ticket:{id}")));
                };
                self.scope_check_space(actor, &t.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("ticket:{id}")))
            }
            // 资产：space_id 为空的存量资产不参与成员校验
            FactoryRequest::AssetRegister(asset) => {
                if asset.space_id.is_empty() {
                    return None;
                }
                self.scope_check_space(actor, &asset.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("asset:{}", asset.id)))
            }
            FactoryRequest::AssetPromote { id } => {
                let Some(a) = self.assets.assets.get(id) else {
                    return Some((abi::ESRCH, format!("资产不存在: {id}"), format!("asset:{id}")));
                };
                if a.space_id.is_empty() {
                    return None;
                }
                self.scope_check_space(actor, &a.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("asset:{id}")))
            }
            // 组装：空间不存在时交给既有校验顺序（蓝图校验先行、落盘组装报 ESRCH）；
            // 空间存在且挂组织才做成员校验
            FactoryRequest::AssemblyBuildDeployment { plan, .. }
            | FactoryRequest::AssemblyExecute { plan } => {
                if self.spaces.get(&plan.space_id).is_none() {
                    return None;
                }
                self.scope_check_space(actor, &plan.space_id, now)
                    .err()
                    .map(|(code, message)| (code, message, format!("deploy:{}", plan.app_id)))
            }
            _ => None,
        }
    }

    /// 成员与对象两层校验。对象所属空间必须存在，且（挂组织时）在调用方
    /// 由 `visible_spaces` 给出的可见域内；成员关系与空间目录漂移显式失败。
    fn scope_check_space(&self, actor: &str, space_id: &str, now: u64) -> Result<(), (u16, String)> {
        if self.spaces.get(space_id).is_none() {
            return Err((abi::ESRCH, format!("空间不存在: {space_id}")));
        }
        let organization = self
            .memberships
            .organization_of(&self.spaces, space_id)
            .map_err(|e| (abi::EINVAL, format!("成员关系表与空间目录漂移: {e}")))?;
        let Some(organization) = organization else {
            // 未挂组织的空间树不在多组织隔离模型内
            return Ok(());
        };
        let visible = self
            .memberships
            .visible_spaces(&self.spaces, actor, &organization, now)
            .map_err(|e| (abi::EINVAL, format!("成员关系表与空间目录漂移: {e}")))?;
        if visible.contains(space_id) {
            Ok(())
        } else {
            Err((
                abi::EPERM,
                format!(
                    "成员拦截({AUDIT_LABEL_SELF_OR_FOREIGN}): 主体 {actor} 在组织 {organization} 的可见空间不含 {space_id}（对象所属空间不在调用方 visible_spaces 内）"
                ),
            ))
        }
    }

    /// 09.1 条款所属标准的适用范围空间（条款或标准不存在时为空——按既有口径不拦，
    /// 由后续校验报错）。
    fn standard_spaces_of_clause(&self, clause_id: &str) -> Vec<String> {
        self.standards
            .clauses
            .get(clause_id)
            .and_then(|c| {
                self.standards
                    .standards
                    .get(&StandardsStore::key(&c.standard_id, &c.standard_version))
            })
            .map(|s| s.scope.spaces.clone())
            .unwrap_or_default()
    }

    /// 09.1 标准域成员校验：标准适用范围含空间时，调用方须对其中至少一个空间可见；
    /// 范围不含空间（组织级/全域标准）不在成员隔离模型内，沿用既有 RBAC（角色层
    /// 已由 `required_action` + `authorize` 把关）。全部范围空间都不可见才拒绝，
    /// 审计目标带首个范围空间。
    fn scope_check_standard_spaces(
        &self,
        actor: &str,
        spaces: &[String],
        now: u64,
    ) -> Option<(u16, String, String)> {
        if spaces.is_empty() {
            return None;
        }
        let mut denial = None;
        for space in spaces {
            match self.scope_check_space(actor, space, now) {
                Ok(()) => return None,
                Err((code, message)) => denial = Some((code, message)),
            }
        }
        denial.map(|(code, message)| {
            (
                code,
                message,
                format!("standard-scope:{}", spaces.first().map(String::as_str).unwrap_or_default()),
            )
        })
    }

    /// 独立签署强制（9.01）：门禁审批人须为目标空间当前在岗的 QA 类岗位成员，
    /// 且不得签署自己提交的制品（`review_scope::may_sign`，qa 列表由 `active_memberships`
    /// 派生）。只在挂组织的空间树上强制；空提交人（存量工单）按无作者处理，may_sign 恒假。
    fn scope_check_independent_signoff(
        &self,
        actor: &str,
        space_id: &str,
        author: &str,
        now: u64,
    ) -> Result<(), (u16, String)> {
        if self
            .memberships
            .organization_of(&self.spaces, space_id)
            .ok()
            .flatten()
            .is_none()
        {
            return Ok(());
        }
        let qa: Vec<(&str, &str)> = self
            .memberships
            .active_memberships(space_id, now)
            .iter()
            .filter(|record| record.post == QA_POST)
            .map(|record| (record.principal.as_str(), space_id))
            .collect();
        if may_sign(actor, author, space_id, &qa) {
            return Ok(());
        }
        let detail = if actor == author {
            format!("提交人 {actor} 不得签署空间 {space_id} 自己提交的制品")
        } else if !qa.contains(&(actor, space_id)) {
            format!("主体 {actor} 不是空间 {space_id} 的在岗 QA（岗位 {QA_POST}）")
        } else {
            format!("主体 {actor} 不满足独立签署的必要条件（空间 {space_id}）")
        };
        Err((abi::EPERM, format!("独立签署拦截({AUDIT_LABEL_SELF_OR_FOREIGN}): {detail}")))
    }

    /// 目录读的过滤域：Admin 不受限（返回 `None`）；其他主体返回全部组织可见空间的并集。
    /// 成员关系与空间目录的漂移显式失败，不悄悄缩圈。
    fn list_scope(&self, actor: &str, role: ActorRole) -> Result<Option<BTreeSet<String>>, String> {
        if role == ActorRole::Admin {
            return Ok(None);
        }
        let now = now_secs();
        let mut visible = BTreeSet::new();
        for organization in self.memberships.organizations() {
            visible.extend(
                self.memberships
                    .visible_spaces(&self.spaces, actor, &organization, now)
                    .map_err(|e| format!("成员关系表与空间目录漂移: {e}"))?,
            );
        }
        Ok(Some(visible))
    }

    /// 05.3 绕过 `begin_as` 的只读聚合路径（`/metrics`、`/api/v1/sbom`）的前置：与
    /// `begin_as` 同一强制点 `reload_memberships`（每请求重载、撤销水位推进、目录不可用
    /// fail-closed）。认证已完成；这里只补成员层。`target` 是审计里的路由标签。
    /// 失败按错误码返回（`EPERM` = 目录不可用拒绝，`EIO` = 落盘失败已停机，
    /// `EINVAL` = 校验失败）。
    pub fn reload_membership_scope(
        &mut self,
        actor: &str,
        role: ActorRole,
        target: &str,
    ) -> Result<(), (u16, String)> {
        let governed = (Action::MetricsRead, target.to_string());
        match self.reload_memberships(actor, role, Some(&governed)) {
            None => Ok(()),
            Some(FactoryResponse::Err { code, message }) => Err((code, message)),
            Some(other) => Err((abi::EPERM, format!("成员关系目录载入结果异常: {other:?}"))),
        }
    }

    /// 05.3 审计读过滤：Admin 全量；非 Admin 只看自己作为行为人的条目，
    /// 以及审计目标能解析到调用方可见空间内的条目（解析不出空间的条目一律不外泄）。
    fn scoped_audits(&self, actor: &str, role: ActorRole) -> Result<Vec<GovernanceAudit>, String> {
        let Some(visible) = self.list_scope(actor, role)? else {
            return Ok(self.audits.clone());
        };
        Ok(self
            .audits
            .iter()
            .filter(|audit| {
                audit.actor == actor
                    || self
                        .audit_target_space(audit)
                        .is_some_and(|space| visible.contains(&space))
            })
            .cloned()
            .collect())
    }

    /// 审计目标 → 对象所属空间。`space:`/`budget:`/`dispatch:` 直接给出空间；
    /// `workflow:`/`gate:`/`ticket:`/`asset:` 反查对象；`template:` 按 "ID@版本" 复合键
    /// 反查模板；其余形状解析不出空间（返回 `None`）。
    fn audit_target_space(&self, audit: &GovernanceAudit) -> Option<String> {
        let (kind, id) = audit.target.split_once(':')?;
        match kind {
            "space" | "budget" | "dispatch" => Some(id.to_string()),
            "workflow" | "gate" => self.workflows.get(id).map(|w| w.space_id.clone()),
            "ticket" => self.tickets.tickets.get(id).map(|t| t.space_id.clone()),
            "asset" => self.assets.assets.get(id).map(|a| a.space_id.clone()),
            "template" => {
                // 注册审计形如 template:<ID>@<版本>；模板执行审计带 #<步骤> 后缀
                // （template:<ID>@<版本>#<步骤>），解析空间时先剥掉步骤后缀
                let key = id.split('#').next().unwrap_or(id);
                self.templates.resolve(key).map(|t| t.space_id.clone())
            }
            "instance" => {
                // 实例审计形如 instance:<实例>#<步骤>（审批拒绝带步骤后缀）
                let key = id.split('#').next().unwrap_or(id);
                self.template_instances.get(key).map(|i| i.template.space_id.clone())
            }
            "event" => {
                // 07.2 事件审计形如 event:<事件 ID>：按事件日志反查事件所属空间
                self.events
                    .seq_of(id)
                    .and_then(|seq| self.events.get(seq))
                    .map(|e| e.space_id.clone())
            }
            "requirement" | "req-report" | "req-draft" | "req-change" => {
                // 06.1/06.2 审计形如 requirement:<org>@<set>:<rev>[#<条目>]、
                // req-report:<org>@<set>:<rev>:<专家标签>[:<尝试号>] 或
                // req-draft:<org>@<set>:<rev>——解析出 org/set/rev 反查需求集记录所属空间
                let (organization, rest) = id.split_once('@')?;
                let (set_id, tail) = rest.split_once(':')?;
                let rev: u64 = tail.split([':', '#']).next()?.parse().ok()?;
                self.requirements.get(organization, set_id, rev).map(|r| r.space_id.clone())
            }
            "milestone" => {
                // 06.2 里程碑审计形如 milestone:<里程碑 ID>：反查里程碑所属空间
                self.plans.milestones.get(id).map(|m| m.space_id.clone())
            }
            "plan" => {
                // 06.2 计划审计形如 plan:<计划 ID>[#<条目>]（派发更新带条目后缀）：
                // 先剥掉条目后缀再反查计划所属空间
                let key = id.split('#').next().unwrap_or(id);
                self.plans.plans.get(key).map(|p| p.space_id.clone())
            }
            "standard" | "doc438c" => {
                // 09.1 标准/导出模板审计形如 standard:<ID>@<版本> / doc438c:<ID>@<版本>：
                // 按标准适用范围的首个空间反查（范围不含空间或对象不存在则解析不出空间）
                self.standards
                    .standards
                    .get(id)
                    .and_then(|s| s.scope.spaces.first().cloned())
            }
            "standards" => {
                // 09.1 适用清单审计形如 standards:applicability:<org>:<space>:<对象类型>
                id.split(':').nth(2).map(str::to_string).filter(|s| !s.is_empty())
            }
            "provenance" => {
                // 09.2 来源绑定/变更审计形如 provenance:<绑定 ID>[#<字段>]：反查绑定所属空间
                let key = id.split('#').next().unwrap_or(id);
                self.provenance.bindings.get(key).map(|b| b.space_id.clone())
            }
            "signature" => {
                // 09.2 验签审计形如 signature:<验签 ID>：反查验签记录所属空间
                self.provenance
                    .verifications
                    .iter()
                    .rev()
                    .find(|v| v.verification_id == id)
                    .map(|v| v.space_id.clone())
            }
            "provenance-exception" => {
                // 09.2 例外审批审计形如 provenance-exception:<例外 ID>：反查例外所属空间
                self.provenance.exceptions.get(id).map(|e| e.space_id.clone())
            }
            "release" => {
                // 09.2 准出核查审计形如 release:<org>:<space>:<摘要>：直接给出空间
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "clause" => {
                // 09.1 条款审计形如 clause:<ID>[#signoff]：反查条款所属标准的首个适用空间
                let key = id.split('#').next().unwrap_or(id);
                self.standards
                    .clauses
                    .get(key)
                    .and_then(|c| {
                        self.standards
                            .standards
                            .get(&StandardsStore::key(&c.standard_id, &c.standard_version))
                    })
                    .and_then(|s| s.scope.spaces.first().cloned())
            }
            "standards-conflict" => {
                // 09.1 冲突裁决审计形如 standards-conflict:<left>|<right>：按左条款反查
                let left = id.split('|').next().unwrap_or(id);
                self.standards
                    .clauses
                    .get(left)
                    .and_then(|c| {
                        self.standards
                            .standards
                            .get(&StandardsStore::key(&c.standard_id, &c.standard_version))
                    })
                    .and_then(|s| s.scope.spaces.first().cloned())
            }
            "evidence" => {
                // 09.1 证据审计形如 evidence:<记录 ID>：反查证据登记的空间
                self.standards.evidence.get(id).map(|e| e.space_id.clone())
            }
            "export438c" => {
                // 09.1 导出审计形如 export438c:<导出 ID>：反查导出绑定的空间
                self.standards.exports.get(id).map(|e| e.space_id.clone())
            }
            "readiness" => {
                // 09.1 证据包审计形如 readiness:<org>:<space>:<对象类型>
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "standard-scope" => {
                // 09.1 标准域成员层拒绝审计形如 standard-scope:<空间>：直接给出空间
                id.split(',').next().map(str::to_string).filter(|s| !s.is_empty())
            }
            "stage" => {
                // 09.3 库登记审计形如 stage:<org>:<space>:<摘要>：直接给出空间
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "promotion" => {
                // 09.3 晋升审计形如 promotion:<晋升 ID>：反查晋升台账记录所属（源）空间
                self.promotions
                    .promotions
                    .iter()
                    .rev()
                    .find(|p| p.promotion_id == id)
                    .map(|p| p.space_id.clone())
            }
            "recheck" | "quality-status" | "classification" => {
                // 09.3 重核/状态导出/分级审计形如 <kind>:<org>:<space>:<摘要>：直接给出空间
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "approval" | "approval-binding" => {
                // 09.3 审批/审批对象绑定审计形如 approval:<org>:<space>:<审批 ID>、
                // approval-binding:<org>:<space>:<kind>:<对象>[#<步骤>]：直接给出空间
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "cross-domain" => self.promotions.cross_domain.get(id).map(|a| a.space_id.clone()),
            "assessment" => self.promotions.assessments.get(id).map(|a| a.space_id.clone()),
            "test-result" => self.promotions.test_results.get(id).map(|r| r.space_id.clone()),
            "evaluation" => self
                .promotions
                .evaluations
                .iter()
                .rev()
                .find(|e| e.evaluation_id == id)
                .map(|e| e.space_id.clone()),
            "assurance-scope" => {
                self.promotions.assurance_scopes.get(id).map(|c| c.space_id.clone())
            }
            "assurance-materials" => self
                .promotions
                .assurance_materials
                .get(id)
                .map(|m| m.space_id.clone()),
            "assurance" => {
                // 09.3 分保核查审计形如 assurance:<org>:<space>:<对象类型>:<摘要>
                id.split(':').nth(1).map(str::to_string).filter(|s| !s.is_empty())
            }
            "work-order-pin" => {
                self.promotions.work_order_pins.get(id).map(|p| p.space_id.clone())
            }
            "replay-auth" => self
                .promotions
                .replay_authorizations
                .get(id)
                .and_then(|a| self.promotions.work_order_pins.get(&a.work_order_id))
                .map(|p| p.space_id.clone()),
            "policy-replay" => self
                .promotions
                .replays
                .iter()
                .rev()
                .find(|r| r.replay_id == id)
                .and_then(|r| self.promotions.work_order_pins.get(&r.work_order_id))
                .map(|p| p.space_id.clone()),
            _ => None,
        }
    }

    /// 05.3 效能聚合同步收窄：Admin 全量；非 Admin 只汇总可见域内的空间/工单/资产/运行工单
    /// 与对应空间账本 token（与列表读同一数据源口径）。
    fn scoped_efficiency(&self, actor: &str, role: ActorRole) -> Result<EfficiencySnapshot, String> {
        let Some(visible) = self.list_scope(actor, role)? else {
            return Ok(self.efficiency_snapshot());
        };
        let mut spaces = self.spaces.clone();
        spaces.spaces.retain(|id, _| visible.contains(id));
        let mut workflows = self.workflows.clone();
        workflows.items.retain(|_, w| visible.contains(&w.space_id));
        let mut assets = self.assets.clone();
        assets
            .assets
            .retain(|_, a| !a.space_id.is_empty() && visible.contains(&a.space_id));
        let mut tickets = self.tickets.clone();
        tickets.tickets.retain(|_, t| visible.contains(&t.space_id));
        let space_tokens = read_gateway_space_tokens(&self.gateway_ledger_path)
            .into_iter()
            .filter(|(space, _)| visible.contains(space))
            .collect();
        Ok(compute_efficiency(&spaces, &workflows, &assets, &tickets, space_tokens))
    }

    /// 05.3 `/api/v1/sbom` 只读聚合路径的资产口径：与 `AssetSearch` 同一可见域——
    /// Admin 全量；非 Admin 只含可见空间内的资产，无空间归属的存量资产不外泄。
    pub fn scoped_assets(&self, actor: &str, role: ActorRole) -> Result<Vec<AssetRecord>, String> {
        let Some(visible) = self.list_scope(actor, role)? else {
            return Ok(self.snapshot_assets());
        };
        Ok(self
            .snapshot_assets()
            .into_iter()
            // 无空间归属的存量资产不进非 Admin 的 SBOM（与 AssetSearch 一致）
            .filter(|a| !a.space_id.is_empty() && visible.contains(&a.space_id))
            .collect())
    }

    /// Tool Proxy 的第一阶段（持锁）：并发上限与七步校验。当场可答的请求在这里落审计。
    /// 不做对端 pid 防伪：只有 `begin_uds` 在校验通过后才调用它。
    fn begin_tool_proxy(&mut self, preq: ToolProxyRequest) -> Deferred<E> {
        match self.proxy.prepare(&self.tools, preq) {
            Prepared::Immediate(resp) => {
                if let Some(err) = self.persist_tool_audit() {
                    return Deferred::Immediate(err);
                }
                Deferred::Immediate(FactoryResponse::ToolProxy(resp))
            }
            Prepared::Run(call) => Deferred::Tool(call),
        }
    }

    /// 把待取的工具审计逐条落盘。任一条失败即停机并返回 `EIO`。
    pub fn persist_tool_audit(&mut self) -> Option<FactoryResponse> {
        for entry in self.proxy.drain_new_audit() {
            if let Err(e) = self.audit_log.append("tool_proxy", &entry) {
                let unpersisted = serde_json::to_string(&entry).unwrap_or_default();
                let msg = self.halt(format!("审计写入失败: {e}；未落盘记录: {unpersisted}"));
                return Some(FactoryResponse::Err { code: abi::EIO, message: msg });
            }
        }
        None
    }

    pub fn reload_enabled_apps(&mut self) -> Result<AppReloadReport, FactoryError> {
        let apps = AppDiscovery::load_registry(&self.app_registry_path)?;
        let managed = managed_kb();
        let mut next = ToolRegistry::load_sources(&self.tools_dir, managed).map_err(ToolError::Registry)?;
        next.load_checked_apps(&apps, managed)?;
        let resources = apps::load_resources(&apps, &next)?;
        for plugin in next.list() {
            let Some(metadata) = next.app_metadata_for_slot(&plugin.slot) else {
                continue;
            };
            if let Err(error) = self.record_audit(GovernanceAudit { actor: "factoryd".into(), actor_role: None, action: Action::ToolManage, target: format!("app:{}@{}:plugin:{}", metadata.app_id, metadata.app_version, metadata.plugin_id), allowed: true, reason: "enabled App Bundle plugin loaded".into() }) {
                return Err(FactoryError::Audit(error));
            }
        }
        for resource in &resources {
            if let Err(error) = self.record_audit(GovernanceAudit {
                actor: "factoryd".into(), actor_role: None, action: Action::ToolManage,
                target: format!("app:{}@{}:{}:{}", resource.app_id, resource.version, resource.kind, resource.id),
                allowed: true, reason: "enabled App resource loaded".into(),
            }) {
                return Err(FactoryError::Audit(error));
            }
        }
        self.app_resources = resources;
        self.tools = next;
        Ok(AppReloadReport {
            loaded_apps: apps.into_iter().map(|app| app.id).collect(),
            loaded_plugins: self.tools.app_plugin_count(),
        })
    }

    /// 工具调用的第三阶段（持锁）：停机检查、记审计、审计落盘。
    pub fn finish_tool(
        &mut self,
        call: PreparedCall<E>,
        outcome: Result<serde_json::Value, ToolExecError>,
    ) -> FactoryResponse {
        if let Some(msg) = &self.halted {
            eprintln!(
                "factoryd: 服务已停机，工具调用结果未落盘: aid={} slot={} method={} ({msg})",
                call.aid, call.slot, call.method
            );
            return FactoryResponse::Err { code: abi::EIO, message: format!("服务已停机: {msg}") };
        }
        let resp = self.proxy.finish(call, outcome);
        if let Some(err) = self.persist_tool_audit() {
            return err;
        }
        FactoryResponse::ToolProxy(resp)
    }

    /// 锁内补完第一阶段的结果。入口线程应改用放锁入口。
    pub fn finish_locked(&mut self, d: Deferred<E>) -> FactoryResponse {
        match d {
            Deferred::Immediate(resp) => resp,
            Deferred::Tool(call) => {
                let outcome = call.run();
                self.finish_tool(call, outcome)
            }
            Deferred::Health(plugins) => probe_health(&self.health_gate, &self.health_waiters, &plugins),
        }
    }

    /// UDS 入口：Tool Proxy 凭对端 pid 归属 aid；其他请求凭对端 uid 查角色表。
    /// 锁内包装，签名与对外行为不变。
    pub fn handle_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> FactoryResponse {
        let deferred = self.begin_uds(caller, request);
        self.finish_locked(deferred)
    }

    fn space_physical_dir(&self, space_id: &str) -> PathBuf {
        self.spaces_root.join(space_id)
    }

    fn ensure_space_dir(&self, space_id: &str) -> Result<PathBuf, String> {
        if !is_safe_id(space_id, 48) {
            return Err(format!("非法空间 ID: {space_id:?}"));
        }
        let dir = self.space_physical_dir(space_id);
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o750)
                .create(&dir)
                .map_err(|e| format!("创建空间物理目录失败 ({}): {e}", dir.display()))?;
        }
        let root = self
            .spaces_root
            .canonicalize()
            .map_err(|e| format!("空间根目录不可访问 ({}): {e}", self.spaces_root.display()))?;
        let canon = dir
            .canonicalize()
            .map_err(|e| format!("空间物理目录不可访问 ({}): {e}", dir.display()))?;
        if !canon.is_dir() {
            return Err(format!("空间物理目录不是目录: {}", canon.display()));
        }
        if canon == root || !canon.starts_with(&root) {
            return Err(format!(
                "空间物理目录越界: {} 不在 {} 之内",
                canon.display(),
                root.display()
            ));
        }
        Ok(canon)
    }

    fn dispatch_inner(&mut self, req: FactoryRequest, actor: &str, role: ActorRole) -> FactoryResponse {
        match req {
            FactoryRequest::SpaceCreate(space) => {
                // 归档过的空间 ID 只能在原部门下重建：跨部门复用会让该 ID 的历史消耗改记到新部门
                let new_dept = match &space.parent_id {
                    None => Some(space.id.clone()),
                    Some(pid) => self.spaces.department_of(pid).ok(),
                };
                if let (Some(old_dept), Some(new_dept)) = (self.budgets.archived_department(&space.id), new_dept) {
                    if old_dept != new_dept {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("空间 {} 曾在部门 {old_dept} 下归档，不能在部门 {new_dept} 下复用", space.id),
                        };
                    }
                }
                if let Err(msg) = self.spaces.create(space.clone()) {
                    return FactoryResponse::Err { code: abi::EINVAL, message: msg };
                }
                if let Err(msg) = self.ensure_space_dir(&space.id) {
                    self.spaces.spaces.remove(&space.id);
                    return FactoryResponse::Err { code: abi::EINVAL, message: msg };
                }
                if let Err(msg) = self.persist_wal(&FactoryWalOp::SpaceCreate(space)) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Ok
            }
            FactoryRequest::SpaceArchive { space_id } => {
                if self.spaces.get(&space_id).is_none() {
                    return FactoryResponse::Err {
                        code: abi::ESRCH,
                        message: format!("空间不存在: {space_id}"),
                    };
                }
                // 有子空间先拒绝：归档父空间会让子空间成孤儿，它们的消耗将不计入任何部门池
                let children: Vec<String> = self
                    .spaces
                    .spaces
                    .values()
                    .filter(|sp| sp.parent_id.as_deref() == Some(space_id.as_str()))
                    .map(|sp| sp.id.clone())
                    .collect();
                if !children.is_empty() {
                    return FactoryResponse::Err {
                        code: abi::EAGAIN,
                        message: format!("空间 {space_id} 仍有子空间 {children:?}，禁止归档"),
                    };
                }
                // 归档前校验底座无该空间活体 Agent；查不到就拒绝，不能跳过校验
                let live = match self.runtime.list() {
                    Ok(live) => live,
                    Err(e) => {
                        return FactoryResponse::Err {
                            code: abi::EAGAIN,
                            message: format!("无法确认空间 {space_id} 是否仍有活体 Agent（底座查询失败: {e}），拒绝归档"),
                        };
                    }
                };
                let active: Vec<Aid> = live
                    .iter()
                    .filter(|a| a.labels.get("rongos.space").map(String::as_str) == Some(space_id.as_str()))
                    .map(|a| a.aid)
                    .collect();
                if !active.is_empty() {
                    return FactoryResponse::Err {
                        code: abi::EAGAIN,
                        message: format!("空间 {space_id} 仍有活体 Agent {active:?}，禁止归档"),
                    };
                }
                // 归档前记下所属部门：账本里该空间的历史消耗仍计入部门预算池
                if let Ok(dept) = self.spaces.department_of(&space_id) {
                    self.budgets.archive(&space_id, &dept);
                }
                self.spaces.spaces.remove(&space_id);
                if let Err(msg) = self.persist_wal(&FactoryWalOp::SpaceArchive { space_id }) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Ok
            }
            FactoryRequest::SpaceList => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Spaces(self.spaces.list().into_iter().cloned().collect()),
                Ok(Some(visible)) => FactoryResponse::Spaces(
                    self.spaces
                        .list()
                        .into_iter()
                        .filter(|sp| visible.contains(&sp.id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::SpaceEffectiveQuota { space_id } => {
                match self.spaces.effective_quota(&space_id) {
                    Ok(q) => FactoryResponse::EffectiveQuota(q),
                    Err(msg) => FactoryResponse::Err { code: abi::ESRCH, message: msg },
                }
            }
            FactoryRequest::SpaceBudget { space_id } => match self.budget_status(&space_id) {
                Ok(st) => FactoryResponse::Budget(st),
                Err(resp) => resp,
            },
            FactoryRequest::SpaceSetBudget { space_id, token_budget } => {
                self.space_set_budget(&space_id, token_budget)
            }
            FactoryRequest::ToolReload if managed_kb() => match self.reload_enabled_apps() {
                Ok(_) => FactoryResponse::Ok,
                Err(e) => FactoryResponse::Err { code: abi::EINVAL, message: e.to_string() },
            },
            FactoryRequest::ToolRegister(p) if managed_kb() && p.slot == "kb.docs" =>
                FactoryResponse::Err { code: abi::EPERM, message: "kb.docs is managed".into() },
            FactoryRequest::ToolRegister(plugin) => match self.tools.register(plugin) {
                Ok(_) => FactoryResponse::Ok,
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::ToolList => {
                FactoryResponse::Tools(self.tools.list().into_iter().cloned().collect())
            }
            FactoryRequest::ToolReload => match ToolRegistry::load_dir(&self.tools_dir) {
                Ok(reg) => {
                    self.app_resources.clear();
                    self.tools = reg;
                    FactoryResponse::Ok
                }
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::AppResources => FactoryResponse::AppResources(self.app_resources.clone()),
            FactoryRequest::AppReload => match self.reload_enabled_apps() {
                Ok(report) => FactoryResponse::AppReload(report),
                Err(error) => FactoryResponse::Err { code: abi::EINVAL, message: error.to_string() },
            },
            FactoryRequest::ToolHealthCheck => FactoryResponse::Err {
                code: abi::EPERM,
                message: "ToolHealthCheck 由 begin_as 处理".into(),
            },
            FactoryRequest::TokenAdd { actor, role } => self.token_add(&actor, role),
            FactoryRequest::DispatchTask {
                space_id,
                role,
                workspace,
                prompt,
                extra_quota,
                line,
            } => self.dispatch_task(&space_id, role, &workspace, &prompt, extra_quota, line, false),

            FactoryRequest::WorkflowCreate {
                id,
                space_id,
                title,
                description,
                workspace,
                line,
            } => self.workflow_create(id, space_id, title, description, workspace, line, actor),
            FactoryRequest::WorkflowList => match self.list_scope(actor, role) {
                Ok(None) => {
                    FactoryResponse::Workflows(self.workflows.list().into_iter().cloned().collect())
                }
                Ok(Some(visible)) => FactoryResponse::Workflows(
                    self.workflows
                        .list()
                        .into_iter()
                        .filter(|w| visible.contains(&w.space_id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::WorkflowGet { id } => match self.workflows.get(&id) {
                Some(w) => FactoryResponse::Workflow(w.clone()),
                None => FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
            },
            FactoryRequest::WorkflowAdvance { id, artifact } => self.workflow_advance(&id, artifact),
            FactoryRequest::WorkflowPauseForGate { id, gate_reason } => {
                self.workflow_pause_for_gate(&id, gate_reason)
            }
            FactoryRequest::WorkflowApproveGate { id } => self.workflow_approve_gate(&id, actor, role),
            FactoryRequest::WorkflowRejectGate { id, reason } => {
                self.workflow_reject_gate(&id, reason)
            }
            FactoryRequest::WorkflowRetryStage { id } => self.workflow_retry_stage(&id),

            FactoryRequest::TemplateRegister(template) => self.template_register(template),
            FactoryRequest::TemplateList { template_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Templates(
                    self.templates
                        .list()
                        .into_iter()
                        .filter(|t| template_id.as_deref().is_none_or(|id| t.id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：只看可见空间内的模板（查询口径与目录读一致）
                Ok(Some(visible)) => FactoryResponse::Templates(
                    self.templates
                        .list()
                        .into_iter()
                        .filter(|t| visible.contains(&t.space_id))
                        .filter(|t| template_id.as_deref().is_none_or(|id| t.id == id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },

            FactoryRequest::TemplateInstanceStart { instance_id, template_id, version } => {
                self.template_instance_start(&instance_id, &template_id, &version, actor)
            }
            FactoryRequest::TemplateNodeComplete { instance_id, step_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Complete(&step_id), actor)
            }
            FactoryRequest::TemplateNodeRetry { instance_id, step_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Retry(&step_id), actor)
            }
            FactoryRequest::TemplateNodeApprove { instance_id, step_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Approve(&step_id), actor)
            }
            FactoryRequest::TemplateNodeObserve { instance_id, step_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Observe(&step_id), actor)
            }
            FactoryRequest::TemplateNodeChange { instance_id, step_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Change(&step_id), actor)
            }
            FactoryRequest::TemplateInstanceTick { instance_id } => {
                self.template_instance_step(&instance_id, TemplateNodeOp::Tick, actor)
            }
            FactoryRequest::TemplateInstanceList { instance_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::TemplateInstances(
                    self.template_instances
                        .values()
                        .filter(|i| instance_id.as_deref().is_none_or(|id| i.instance_id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：只看可见空间内的实例（查询口径与目录读一致）
                Ok(Some(visible)) => FactoryResponse::TemplateInstances(
                    self.template_instances
                        .values()
                        .filter(|i| visible.contains(&i.template.space_id))
                        .filter(|i| instance_id.as_deref().is_none_or(|id| i.instance_id == id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },

            FactoryRequest::WorkflowEventDeliver {
                event_id,
                causal_id,
                organization,
                space_id,
                workflow_id,
                step,
                attempt,
                payload,
            } => self.workflow_event_deliver(
                &event_id,
                causal_id.as_deref(),
                &organization,
                &space_id,
                &workflow_id,
                &step,
                attempt,
                &payload,
                actor,
                role,
            ),
            FactoryRequest::WorkflowEventPull { after, limit } => match self.list_scope(actor, role) {
                Ok(scope) => {
                    let (entries, next_cursor) =
                        self.events.pull_after(after, limit as usize, |e: &WorkflowEvent| {
                            scope.as_ref().is_none_or(|vis| vis.contains(&e.space_id))
                        });
                    FactoryResponse::EventLog { entries, next_cursor }
                }
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::WorkflowEventConfirm { subscriber, cursor } => {
                self.workflow_event_confirm(&subscriber, cursor)
            }

            FactoryRequest::RequirementImport {
                organization,
                space_id,
                set_id,
                rev,
                source_id,
                source_anchor,
                source_text,
                items,
            } => self.requirement_import(
                &organization,
                &space_id,
                &set_id,
                rev,
                &source_id,
                &source_anchor,
                &source_text,
                &items,
                actor,
                role,
            ),
            FactoryRequest::RequirementItemConfirm { organization, set_id, rev, item_id } => {
                self.requirement_item_confirm(&organization, &set_id, rev, &item_id, actor, role)
            }
            FactoryRequest::RequirementReportSubmit {
                organization,
                set_id,
                rev,
                specialist,
                attempt,
                aid,
                summary,
                failure,
            } => self.requirement_report_submit(
                &organization,
                &set_id,
                rev,
                specialist,
                attempt,
                aid,
                &summary,
                failure.as_deref(),
                actor,
                role,
            ),
            FactoryRequest::RequirementReportReject { organization, set_id, rev, specialist, reason } => {
                self.requirement_report_reject(&organization, &set_id, rev, specialist, &reason, actor, role)
            }
            FactoryRequest::RequirementAdjudicate {
                organization,
                set_id,
                rev,
                left,
                right,
                outcome,
                reason,
            } => self.requirement_adjudicate(&organization, &set_id, rev, &left, &right, outcome, &reason, actor, role),
            FactoryRequest::RequirementFreeze { organization, set_id, rev } => {
                self.requirement_freeze(&organization, &set_id, rev, actor, role)
            }
            FactoryRequest::MilestoneSchedule {
                organization,
                set_id,
                rev,
                milestone_id,
                iteration,
                release,
                capacity,
            } => self.milestone_schedule(
                &organization, &set_id, rev, &milestone_id, &iteration, &release, capacity, actor, role,
            ),
            FactoryRequest::MilestoneList { set_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Milestones(
                    self.plans
                        .milestones
                        .values()
                        .filter(|m| set_id.as_deref().is_none_or(|id| m.set_id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：只看可见空间内的里程碑（查询口径与目录读一致）
                Ok(Some(visible)) => FactoryResponse::Milestones(
                    self.plans
                        .milestones
                        .values()
                        .filter(|m| visible.contains(&m.space_id))
                        .filter(|m| set_id.as_deref().is_none_or(|id| m.set_id == id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::RequirementDraftGenerate { organization, set_id, rev } => {
                self.requirement_draft_generate(&organization, &set_id, rev, actor, role)
            }
            FactoryRequest::RequirementDraftIssue { organization, set_id, rev, sections } => {
                self.requirement_draft_issue(&organization, &set_id, rev, &sections, actor, role)
            }
            FactoryRequest::RequirementVersionPlan {
                organization,
                set_id,
                rev,
                milestone_id,
                plan_id,
                role: dispatch_role,
                group_capacity,
            } => self.requirement_version_plan(
                &organization,
                &set_id,
                rev,
                &milestone_id,
                &plan_id,
                &dispatch_role,
                group_capacity,
                actor,
                role,
            ),
            FactoryRequest::RequirementDispatchUpdate {
                organization,
                set_id,
                rev,
                plan_id,
                item_id,
                action,
            } => self.requirement_dispatch_update(&organization, &set_id, rev, &plan_id, &item_id, action, actor, role),
            FactoryRequest::RequirementChangeAnalyze { organization, set_id, rev, max_depth } => {
                self.requirement_change_analyze(&organization, &set_id, rev, max_depth, actor, role)
            }
            FactoryRequest::RequirementChangeList { set_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::RequirementChanges(
                    self.changes
                        .changes
                        .values()
                        .filter(|c| set_id.as_deref().is_none_or(|id| c.set_id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：只看可见空间内的变更（查询口径与目录读一致）
                Ok(Some(visible)) => FactoryResponse::RequirementChanges(
                    self.changes
                        .changes
                        .values()
                        .filter(|c| visible.contains(&c.space_id))
                        .filter(|c| set_id.as_deref().is_none_or(|id| c.set_id == id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::RequirementChangeConfirm { organization, set_id, rev } => {
                self.requirement_change_confirm(&organization, &set_id, rev, actor, role)
            }
            FactoryRequest::RequirementExternalUpdate {
                organization,
                space_id,
                set_id,
                source_id,
                rev,
                source_anchor,
                source_text,
                items,
                max_depth,
            } => self.requirement_external_update(
                &organization,
                &space_id,
                &set_id,
                &source_id,
                rev,
                &source_anchor,
                &source_text,
                &items,
                max_depth,
                actor,
                role,
            ),
            FactoryRequest::RequirementSourceQuery { source_id } => {
                self.requirement_source_query(&source_id, actor, role)
            }
            // —— 09.1 质量证据中心 ——
            FactoryRequest::StandardsRegister {
                standard_id,
                category,
                version,
                organizations,
                spaces,
                object_types,
                source,
            } => self.standards_register(
                &standard_id,
                category,
                &version,
                organizations,
                spaces,
                object_types,
                &source,
                actor,
                role,
            ),
            FactoryRequest::StandardsControl { standard_id, version } => {
                self.standards_control(&standard_id, &version, actor, role)
            }
            FactoryRequest::StandardsClauseRegister {
                clause_id,
                standard_id,
                standard_version,
                topic,
                anchor,
                rule_version,
            } => self.standards_clause_register(
                Clause {
                    clause_id,
                    standard_id,
                    standard_version,
                    topic,
                    anchor,
                    rule_version,
                },
                actor,
                role,
            ),
            FactoryRequest::StandardsClauseSignoff { clause_id, digest, valid_until_ms } => {
                self.standards_clause_signoff(&clause_id, &digest, valid_until_ms, actor, role)
            }
            FactoryRequest::StandardsAdjudicate { left, right, outcome, basis } => {
                self.standards_adjudicate(&left, &right, outcome, &basis, actor, role)
            }
            FactoryRequest::StandardsList { standard_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Standards(
                    self.standards
                        .standards
                        .values()
                        .filter(|s| standard_id.as_deref().is_none_or(|id| s.standard_id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：按适用范围过滤——空间维须与可见域相交（空 = 不限），
                // 组织维须与可见空间所属组织相交（空 = 不限）
                Ok(Some(visible)) => {
                    let mut orgs = BTreeSet::new();
                    for space in &visible {
                        if let Ok(Some(org)) = self.memberships.organization_of(&self.spaces, space) {
                            orgs.insert(org);
                        }
                    }
                    FactoryResponse::Standards(
                        self.standards
                            .standards
                            .values()
                            .filter(|s| {
                                s.scope.spaces.is_empty()
                                    || s.scope.spaces.iter().any(|sp| visible.contains(sp))
                            })
                            .filter(|s| {
                                s.scope.organizations.is_empty()
                                    || s.scope.organizations.iter().any(|o| orgs.contains(o))
                            })
                            .filter(|s| standard_id.as_deref().is_none_or(|id| s.standard_id == id))
                            .cloned()
                            .collect(),
                    )
                }
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::StandardsApplicability { organization, space_id, object_type } => {
                FactoryResponse::StandardsApplicability(self.standards.applicability(
                    &organization,
                    &space_id,
                    &object_type,
                    now_ms(),
                ))
            }
            FactoryRequest::StandardsTemplateRegister { template_id, version } => {
                self.standards_template_register(&template_id, &version, actor, role)
            }
            FactoryRequest::StandardsTemplateAuthorize { template_id, version } => {
                self.standards_template_authorize(&template_id, &version, actor, role)
            }
            FactoryRequest::Gjb438cExportCreate {
                export_id,
                template_id,
                template_version,
                organization,
                space_id,
                object_type,
                artifact_digest,
                input,
                references,
            } => self.gjb438c_export_create(
                &export_id,
                &template_id,
                &template_version,
                &organization,
                &space_id,
                &object_type,
                &artifact_digest,
                &input,
                &references,
                actor,
                role,
            ),
            FactoryRequest::EvidenceRegister {
                organization,
                space_id,
                record_id,
                kind,
                tool_identity,
                build_id,
                artifact_digest,
                expires_at_ms,
                source_ref,
            } => self.evidence_register(
                &organization,
                &space_id,
                &record_id,
                kind,
                &tool_identity,
                &build_id,
                &artifact_digest,
                expires_at_ms,
                &source_ref,
                actor,
                role,
            ),
            FactoryRequest::Gjb5000bPackage { organization, space_id, object_type, artifact_digest } => {
                self.gjb5000b_package(&organization, &space_id, &object_type, &artifact_digest, actor, role)
            }
            FactoryRequest::ProvenanceToolRegister { vendor, tool_id, version } => {
                self.provenance_tool_register(&vendor, &tool_id, &version, actor, role)
            }
            FactoryRequest::ProvenancePolicyRegister {
                policy_id,
                version,
                algorithm,
                trust_roots,
                required_signers,
            } => self.provenance_policy_register(
                &policy_id,
                &version,
                &algorithm,
                trust_roots,
                required_signers,
                actor,
                role,
            ),
            FactoryRequest::ProvenancePolicyControl { policy_id, version } => {
                self.provenance_policy_control(&policy_id, &version, actor, role)
            }
            FactoryRequest::ProvenanceBindingRegister {
                organization,
                space_id,
                binding_id,
                artifact_id,
                artifact_digest,
                source_commit,
                dependencies,
                build_env,
                tool,
                signer,
            } => self.provenance_binding_register(
                &organization,
                &space_id,
                &binding_id,
                &artifact_id,
                &artifact_digest,
                &source_commit,
                dependencies,
                build_env,
                tool,
                &signer,
                actor,
                role,
            ),
            FactoryRequest::ProvenanceSignatureVerify {
                organization,
                space_id,
                verification_id,
                artifact_digest,
                policy_id,
                policy_version,
                submission,
            } => self.provenance_signature_verify(
                &organization,
                &space_id,
                &verification_id,
                &artifact_digest,
                &policy_id,
                &policy_version,
                submission,
                actor,
                role,
            ),
            FactoryRequest::ProvenanceSignerRevoke { organization, signer, reason } => self
                .provenance_signer_revocation(
                    &organization,
                    &signer,
                    &reason,
                    SignerRevocationAction::Revoke,
                    actor,
                    role,
                ),
            FactoryRequest::ProvenanceSignerReinstate { organization, signer, basis } => self
                .provenance_signer_revocation(
                    &organization,
                    &signer,
                    &basis,
                    SignerRevocationAction::Reinstate,
                    actor,
                    role,
                ),
            FactoryRequest::ProvenanceRulePackSet { pack_id, version, valid_until_ms } => {
                self.provenance_rule_pack_set(&pack_id, &version, valid_until_ms, actor, role)
            }
            FactoryRequest::ProvenanceRulePackList => self.provenance_rule_pack_list(actor, role),
            FactoryRequest::ProvenanceExceptionRegister {
                organization,
                space_id,
                exception_id,
                artifact_digest,
                requirement,
                reason,
                valid_until_ms,
            } => self.provenance_exception_register(
                &organization,
                &space_id,
                &exception_id,
                &artifact_digest,
                &requirement,
                &reason,
                valid_until_ms,
                actor,
                role,
            ),
            FactoryRequest::ProvenanceReleaseGate { organization, space_id, artifact_digest, rule_packs } => {
                self.provenance_release_gate(&organization, &space_id, &artifact_digest, &rule_packs, actor, role)
            }
            FactoryRequest::PromotionStageRegister { organization, space_id, artifact_digest, author } => {
                self.promotion_stage_register(&organization, &space_id, &artifact_digest, &author, actor, role)
            }
            FactoryRequest::PromotionCreate {
                promotion_id,
                organization,
                space_id,
                target_space_id,
                artifact_digest,
                to_stage,
                object_type,
            } => self.promotion_create(
                &promotion_id,
                &organization,
                &space_id,
                target_space_id.as_deref(),
                &artifact_digest,
                to_stage,
                &object_type,
                actor,
                role,
            ),
            FactoryRequest::QualityRecheck { organization, space_id, target_space_id, object_type, artifact_digest } => {
                self.quality_recheck(
                    &organization,
                    &space_id,
                    target_space_id.as_deref(),
                    &object_type,
                    &artifact_digest,
                    actor,
                    role,
                )
            }
            FactoryRequest::QualityStatus { organization, space_id, object_type, artifact_digest } => {
                self.quality_status(&organization, &space_id, &object_type, &artifact_digest, actor, role)
            }
            FactoryRequest::QualityApprove {
                approval_id,
                organization,
                space_id,
                target_space_id,
                artifact_digest,
                object_type,
                subject,
            } => self.quality_approve(
                &approval_id,
                &organization,
                &space_id,
                target_space_id.as_deref(),
                &artifact_digest,
                &object_type,
                &subject,
                actor,
                role,
            ),
            FactoryRequest::ApprovalObjectBind {
                object_kind,
                object_id,
                step_id,
                organization,
                space_id,
                object_type,
                artifact_digest,
            } => self.approval_object_bind(
                object_kind,
                &object_id,
                step_id.as_deref(),
                &organization,
                &space_id,
                &object_type,
                &artifact_digest,
                actor,
                role,
            ),
            FactoryRequest::ClassificationMarkSet { organization, space_id, artifact_digest, level } => {
                self.classification_mark_set(&organization, &space_id, &artifact_digest, level, actor, role)
            }
            FactoryRequest::CrossDomainApprove {
                approval_id,
                organization,
                space_id,
                from_space_id,
                artifact_digest,
                reason,
                valid_until_ms,
            } => self.cross_domain_approve(
                &approval_id,
                &organization,
                &space_id,
                from_space_id.as_deref(),
                &artifact_digest,
                &reason,
                valid_until_ms,
                actor,
                role,
            ),
            FactoryRequest::AssessmentRegister {
                assessment_id,
                organization,
                space_id,
                artifact_digest,
                authority,
                conclusion,
                materials_ref,
                valid_until_ms,
            } => self.assessment_register(
                &assessment_id,
                &organization,
                &space_id,
                &artifact_digest,
                &authority,
                conclusion,
                &materials_ref,
                valid_until_ms,
                actor,
                role,
            ),
            FactoryRequest::TestResultRegister {
                result_id,
                organization,
                space_id,
                artifact_digest,
                tool_identity,
                build_id,
                process_exit_code,
                cases,
                source_ref,
            } => self.test_result_register(
                &result_id,
                &organization,
                &space_id,
                &artifact_digest,
                &tool_identity,
                &build_id,
                process_exit_code,
                cases,
                &source_ref,
                actor,
                role,
            ),
            FactoryRequest::ReleaseQualityGate { evaluation_id, organization, space_id, artifact_digest, subject } => {
                self.release_quality_gate(
                    &evaluation_id,
                    &organization,
                    &space_id,
                    &artifact_digest,
                    &subject,
                    actor,
                    role,
                )
            }
            FactoryRequest::AssuranceScopeConfirm {
                confirmation_id,
                organization,
                space_id,
                object_type,
                artifact_digest,
                standards,
            } => self.assurance_scope_confirm(
                &confirmation_id,
                &organization,
                &space_id,
                &object_type,
                &artifact_digest,
                standards,
                actor,
                role,
            ),
            FactoryRequest::AssuranceMaterialsRegister {
                materials_id,
                organization,
                space_id,
                artifact_digest,
                audit_ref,
                assessment_ref,
            } => self.assurance_materials_register(
                &materials_id,
                &organization,
                &space_id,
                &artifact_digest,
                &audit_ref,
                &assessment_ref,
                actor,
                role,
            ),
            FactoryRequest::AssuranceCheck { organization, space_id, object_type, artifact_digest } => {
                self.assurance_check(&organization, &space_id, &object_type, &artifact_digest, actor, role)
            }
            FactoryRequest::PolicyVersionRegister { policy_id, version, source } => {
                self.policy_version_register(&policy_id, &version, &source, actor, role)
            }
            FactoryRequest::PolicyVersionControl { policy_id, version } => {
                self.policy_version_control(&policy_id, &version, actor, role)
            }
            FactoryRequest::WorkOrderPin { work_order_id, organization, space_id, policy_id } => {
                self.work_order_pin(&work_order_id, &organization, &space_id, &policy_id, actor, role)
            }
            FactoryRequest::ReplayAuthorizationRegister {
                authorization_id,
                work_order_id,
                policy_id,
                version,
                valid_until_ms,
            } => self.replay_authorization_register(
                &authorization_id,
                &work_order_id,
                &policy_id,
                &version,
                valid_until_ms,
                actor,
                role,
            ),
            FactoryRequest::PolicyReplay { replay_id, work_order_id } => {
                self.policy_replay(&replay_id, &work_order_id, actor, role)
            }
            FactoryRequest::RequirementList { set_id } => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Requirements(
                    self.requirements
                        .list()
                        .into_iter()
                        .filter(|r| set_id.as_deref().is_none_or(|id| r.set_id == id))
                        .cloned()
                        .collect(),
                ),
                // 非 Admin：只看可见空间内的需求集（查询口径与目录读一致）
                Ok(Some(visible)) => FactoryResponse::Requirements(
                    self.requirements
                        .list()
                        .into_iter()
                        .filter(|r| visible.contains(&r.space_id))
                        .filter(|r| set_id.as_deref().is_none_or(|id| r.set_id == id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },

            FactoryRequest::AssetRegister(asset) => {
                if let Err(msg) = self.assets.register(asset.clone()) {
                    return FactoryResponse::Err { code: abi::EINVAL, message: msg };
                }
                // 只把入库后的记录写进 WAL 并回给客户端：不回显客户端原记录
                let stored = match self.assets.assets.get(&asset.id).cloned() {
                    Some(rec) => rec,
                    None => {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: "资产入库后读取失败".into(),
                        }
                    }
                };
                if let Err(msg) = self.persist_wal(&FactoryWalOp::AssetRegister(stored.clone())) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Asset(stored)
            }
            FactoryRequest::AssetPromote { id } => match self.assets.promote(&id).cloned() {
                Ok(rec) => {
                    if let Err(msg) = self.persist_wal(&FactoryWalOp::AssetPromote { id }) {
                        return FactoryResponse::Err { code: abi::EIO, message: msg };
                    }
                    FactoryResponse::Asset(rec)
                }
                Err(msg) => FactoryResponse::Err { code: abi::ESRCH, message: msg },
            },
            FactoryRequest::AssetSearch { kind, keyword, verified_only } => {
                let list = match self.list_scope(actor, role) {
                    Ok(None) => self.assets.search(kind, keyword.as_deref(), verified_only),
                    Ok(Some(visible)) => self
                        .assets
                        .search(kind, keyword.as_deref(), verified_only)
                        .into_iter()
                        // 无空间归属的存量资产不进非 Admin 的目录结果
                        .filter(|a| !a.space_id.is_empty() && visible.contains(&a.space_id))
                        .collect(),
                    Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                FactoryResponse::Assets(list.into_iter().cloned().collect())
            }

            FactoryRequest::ToolProxy(_) => FactoryResponse::Err {
                code: abi::EPERM,
                message: "Tool Proxy 只能经 UDS 调用".into(),
            },

            FactoryRequest::GovernanceCheck { action, target } => {
                // 预检按认证身份裁决并落审计：请求里没有自称身份的空间。
                let (allowed, reason) = match authorize(role, action) {
                    Ok(()) => (true, "ok".to_string()),
                    Err(msg) => (false, msg),
                };
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed,
                    reason: reason.clone(),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                if allowed {
                    FactoryResponse::Ok
                } else {
                    FactoryResponse::Err { code: abi::EPERM, message: reason }
                }
            }
            FactoryRequest::AuditList => match self.scoped_audits(actor, role) {
                Ok(audits) => FactoryResponse::Audits(audits),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::CountersignList => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Countersigns(self.countersigns.entries().to_vec()),
                Ok(Some(visible)) => FactoryResponse::Countersigns(
                    self.countersigns
                        .entries()
                        .iter()
                        .filter(|record| visible.contains(&record.space_id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::PriceEstimate(req) => {
                let space_tokens = read_gateway_space_tokens(&self.gateway_ledger_path);
                FactoryResponse::Pricing(estimate_pricing_calibrated(
                    &req,
                    &self.workflows,
                    &space_tokens,
                ))
            }
            FactoryRequest::EfficiencyReport => match self.scoped_efficiency(actor, role) {
                Ok(snapshot) => FactoryResponse::Efficiency(snapshot),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::TicketOpen {
                id,
                space_id,
                reporter,
                reporter_party,
                title,
                detail,
            } => {
                let ticket = Ticket {
                    id,
                    space_id,
                    reporter,
                    reporter_party,
                    title,
                    detail,
                    status: TicketStatus::Open,
                };
                if let Err(msg) = self.tickets.open(ticket.clone()) {
                    return FactoryResponse::Err { code: abi::EINVAL, message: msg };
                }
                if let Err(msg) = self.persist_wal(&FactoryWalOp::TicketOpen(ticket.clone())) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Ticket(ticket)
            }
            FactoryRequest::TicketTriage { id, ops_owner } => {
                match self.tickets.triage(&id, ops_owner.clone()).cloned() {
                    Ok(t) => {
                        if let Err(msg) = self.persist_wal(&FactoryWalOp::TicketTriage { id, ops_owner }) {
                            return FactoryResponse::Err { code: abi::EIO, message: msg };
                        }
                        FactoryResponse::Ticket(t)
                    }
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                }
            }
            FactoryRequest::TicketEscalateToWorkflow {
                ticket_id,
                workflow_id,
                workspace,
                line,
            } => {
                let (space_id, title, detail) = match self.tickets.tickets.get(&ticket_id) {
                    Some(t) => (t.space_id.clone(), t.title.clone(), t.detail.clone()),
                    None => {
                        return FactoryResponse::Err {
                            code: abi::ESRCH,
                            message: format!("运行工单不存在: {ticket_id}"),
                        };
                    }
                };
                let wf_resp = self.workflow_create(
                    workflow_id.clone(),
                    space_id,
                    format!("[运维转研] {title}"),
                    detail,
                    workspace,
                    line,
                    actor,
                );
                if let FactoryResponse::Err { .. } = wf_resp {
                    return wf_resp;
                }
                match self.tickets.escalate(&ticket_id, workflow_id.clone()).cloned() {
                    Ok(t) => {
                        if let Err(msg) = self.persist_wal(&FactoryWalOp::TicketEscalate {
                            id: ticket_id,
                            workflow_id,
                        }) {
                            return FactoryResponse::Err { code: abi::EIO, message: msg };
                        }
                        FactoryResponse::Ticket(t)
                    }
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                }
            }
            FactoryRequest::TicketResolve { id, resolution } => {
                match self.tickets.resolve(&id, resolution.clone()).cloned() {
                    Ok(t) => {
                        if let Err(msg) = self.persist_wal(&FactoryWalOp::TicketResolve { id, resolution }) {
                            return FactoryResponse::Err { code: abi::EIO, message: msg };
                        }
                        FactoryResponse::Ticket(t)
                    }
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                }
            }
            FactoryRequest::TicketClose { id } => match self.tickets.close(&id).cloned() {
                Ok(t) => {
                    if let Err(msg) = self.persist_wal(&FactoryWalOp::TicketClose { id }) {
                        return FactoryResponse::Err { code: abi::EIO, message: msg };
                    }
                    FactoryResponse::Ticket(t)
                }
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },
            FactoryRequest::TicketList => match self.list_scope(actor, role) {
                Ok(None) => FactoryResponse::Tickets(self.tickets.list().into_iter().cloned().collect()),
                Ok(Some(visible)) => FactoryResponse::Tickets(
                    self.tickets
                        .list()
                        .into_iter()
                        .filter(|t| visible.contains(&t.space_id))
                        .cloned()
                        .collect(),
                ),
                Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            },

            FactoryRequest::LineLoadPack { kind } => {
                let plugins = factory_toolbus::lines::plugins_for_line(kind);
                let count = plugins.len();
                for p in plugins {
                    if let Err(msg) = self.tools.register(p) {
                        return FactoryResponse::Err { code: abi::EINVAL, message: msg };
                    }
                }
                FactoryResponse::LineLoaded {
                    kind,
                    loaded_plugins: count,
                }
            }
            FactoryRequest::AssemblyBuildDeployment { plan, require_verified } => {
                match plan.build_deployment(&self.assets, require_verified) {
                    Ok(manifest) => FactoryResponse::Deployment(manifest),
                    Err(err) => assembly_err(err),
                }
            }
            FactoryRequest::AssemblyExecute { plan } => {
                // 先校验蓝图（不碰磁盘）：非法或未晋升是 EINVAL，构件资产不存在是 ESRCH
                if let Err(err) = plan.build_deployment(&self.assets, true) {
                    return assembly_err(err);
                }
                if self.spaces.get(&plan.space_id).is_none() {
                    return FactoryResponse::Err {
                        code: abi::ESRCH,
                        message: format!("空间不存在: {}", plan.space_id),
                    };
                }
                let dist_root = match self.ensure_space_dir(&plan.space_id) {
                    Ok(dir) => dir.join("dist"),
                    Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                if !dist_root.exists() {
                    if let Err(e) = std::fs::DirBuilder::new().mode(0o750).create(&dist_root) {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("创建组装输出目录失败 ({}): {e}", dist_root.display()),
                        };
                    }
                }
                match assemble(&plan, &self.assets, &self.shared_root, &dist_root) {
                    Ok(res) => FactoryResponse::Assembled(res),
                    Err(err) => assembly_err(err),
                }
            }
        }
    }

    /// workspace 必须是已存在的目录，canonicalize 后位于 workspaces root 之内且不是 root 本身。
    fn validate_workspace(&self, workspace: &str) -> Result<PathBuf, String> {
        let ws_root = self
            .workspaces_root
            .canonicalize()
            .map_err(|e| format!("workspaces root 不可访问 ({}): {e}", self.workspaces_root.display()))?;
        let ws = Path::new(workspace)
            .canonicalize()
            .map_err(|e| format!("workspace 不存在或不可访问 ({workspace}): {e}"))?;
        if !ws.is_dir() {
            return Err(format!("workspace 不是目录: {workspace}"));
        }
        if ws == ws_root || !ws.starts_with(&ws_root) {
            return Err(format!("workspace 越界: {workspace} 不在 {} 之内", ws_root.display()));
        }
        Ok(ws)
    }

    /// 设部门预算池：只认部门空间，先改内存再落 WAL（落盘失败即停机）。
    fn space_set_budget(&mut self, space_id: &str, token_budget: u64) -> FactoryResponse {
        match self.spaces.get(space_id).map(|sp| sp.kind) {
            None => FactoryResponse::Err { code: abi::ESRCH, message: format!("空间不存在: {space_id}") },
            Some(kind) if kind != SpaceKind::Department => FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("预算池只能设在部门空间上，{space_id} 是 {kind:?}"),
            },
            Some(_) => {
                self.budgets.set(space_id, token_budget);
                if let Err(msg) = self.persist_wal(&FactoryWalOp::BudgetSet {
                    space_id: space_id.to_string(),
                    token_budget,
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Ok
            }
        }
    }

    /// 空间所属部门的预算水位。读不到底座在途 Agent 或 gateway 账本时拒绝回答（EAGAIN），
    /// 不给猜出来的数字。
    fn budget_status(&self, space_id: &str) -> Result<BudgetStatus, FactoryResponse> {
        let dept = match self.spaces.department_of(space_id) {
            Ok(dept) => dept,
            Err(msg) => return Err(FactoryResponse::Err { code: abi::ESRCH, message: msg }),
        };
        let live = match self.runtime.list() {
            Ok(live) => live,
            Err(e) => {
                return Err(FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("无法确认部门 {dept} 的在途 Agent（底座查询失败: {e}），拒绝预算判断"),
                })
            }
        };
        let view = match budget::read_budget_view(&self.gateway_ledger_path) {
            Ok(view) => view,
            Err(e) => {
                return Err(FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("无法读取 gateway 账本（{e}），拒绝预算判断"),
                })
            }
        };
        Ok(budget::status(&self.budgets, &self.spaces, &view, &live, &dept))
    }

    /// 派发前的预算池校验。部门没有池时不做任何读取，直接放行。
    fn check_budget(&self, space_id: &str, requested: u64) -> Result<(), FactoryResponse> {
        let dept = match self.spaces.department_of(space_id) {
            Ok(dept) => dept,
            Err(msg) => return Err(FactoryResponse::Err { code: abi::ESRCH, message: msg }),
        };
        let Some(pool) = self.budgets.pool(&dept) else {
            return Ok(());
        };
        if requested == 0 {
            return Err(FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!(
                    "部门 {dept} 设有预算池 {pool}，但本次派发的单 Agent token 配额为 0（不限）；请先给空间设上限"
                ),
            });
        }
        let st = self.budget_status(space_id)?;
        if !st.unbounded.is_empty() {
            return Err(FactoryResponse::Err {
                code: abi::EPERM,
                message: format!(
                    "部门 {dept} 的预算池 {pool} 无法担保：活体 Agent {:?} 的单 Agent token 配额为 0（不限）",
                    st.unbounded
                ),
            });
        }
        let committed = st.used.checked_add(st.reserved).and_then(|v| v.checked_add(requested));
        match committed {
            Some(v) if v <= pool => Ok(()),
            _ => Err(FactoryResponse::Err {
                code: abi::EPERM,
                message: format!(
                    "部门 {dept} 预算不足：池 {pool}，已用 {}，在途占用 {}，本次请求 {requested}",
                    st.used, st.reserved
                ),
            }),
        }
    }

    /// 仅工单传入产线。版本须显式选择专属槽位，祖先仍可收窄授权。
    fn dispatch_slots(
        &self,
        space_id: &str,
        profile: &mut RoleProfile,
        workflow_line: Option<&str>,
    ) -> Result<Option<BTreeSet<String>>, FactoryResponse> {
        let space_allowed = self.spaces.effective_allowed_slots(space_id)
            .map_err(|message| FactoryResponse::Err { code: abi::EINVAL, message })?;
        if let Some(line) = workflow_line {
            let role_key = match profile.role {
                RoleKind::AiDesign => "design",
                RoleKind::AiCode => "code",
                RoleKind::AiOps => "ops",
                _ => "none",
            };
            let release = self.spaces.get(space_id).filter(|s| s.kind == SpaceKind::Release);
            let slot = release.and_then(|s| factory_core::line_access::extra_slot(line, role_key, &s.allowed_slots));
            if let Some(slot) = slot {
                if !space_allowed.as_ref().is_some_and(|a| a.contains(slot)) {
                    return Err(FactoryResponse::Err { code: abi::EPERM, message: format!("space denies {slot}") });
                }
                if !self.tools.get_slot(slot).is_some_and(|p| p.stage == profile.stage) {
                    return Err(FactoryResponse::Err { code: abi::ESRCH, message: format!("missing stage tool {slot}") });
                }
                profile.allowed_slots.push(slot.to_owned());
            }
        }
        Ok(space_allowed)
    }

    /// 在写入出口审批或吊销旧授权前，按实际派发的同一策略检查下一阶段。
    fn preflight_next_stage(&self, id: &str) -> Result<(), FactoryResponse> {
        let item = self.workflows.get(id).ok_or_else(|| FactoryResponse::Err {
            code: abi::ESRCH, message: format!("工单不存在: {id}"),
        })?;
        if let Some(next) = next_stage(item.current_stage) {
            let mut profile = profile_for(primary_role_for_stage(next));
            self.dispatch_slots(&item.space_id, &mut profile, Some(&item.line))?;
        }
        Ok(())
    }

    fn dispatch_task(
        &mut self,
        space_id: &str,
        role: RoleKind,
        workspace: &str,
        prompt: &str,
        extra_quota: Option<Quota>,
        line: Option<String>,
        from_workflow: bool,
    ) -> FactoryResponse {
        let space_quota = match self.spaces.effective_quota(space_id) {
            Ok(q) => q,
            Err(msg) => return FactoryResponse::Err { code: abi::ESRCH, message: msg },
        };
        let mut profile = profile_for(role);
        let workspace_canon = match self.validate_workspace(workspace) {
            Ok(p) => p,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        if workspace_canon.to_str().is_none() {
            return FactoryResponse::Err { code: abi::EINVAL, message: "workspace 路径不是合法 UTF-8".into() };
        }
        let mut effective_quota = cap_quota(&space_quota, &profile.default_quota);
        if let Some(extra) = extra_quota {
            effective_quota = cap_quota(&effective_quota, &extra);
        }

        if let Err(resp) = self.check_budget(space_id, effective_quota.tokens) {
            return resp;
        }
        let assets = match self.spaces.effective_shared_assets(space_id) {
            Ok(v) => v,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        let mut ro_mounts: Vec<MountSpec> = Vec::with_capacity(assets.len());
        if !assets.is_empty() {
            let shared_canon = match self.shared_root.canonicalize() {
                Ok(p) => p,
                Err(e) => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("共享资源库不可访问 ({}): {e}", self.shared_root.display()),
                    }
                }
            };
            for asset in assets {
                if !is_safe_id(&asset, 48) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("非法共享资产名: {asset:?}"),
                    };
                }
                let src = self.shared_root.join(&asset);
                let src_canon = match src.canonicalize() {
                    Ok(p) => p,
                    Err(e) => {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("共享资产目录不存在或不可访问 ({}): {e}", src.display()),
                        }
                    }
                };
                if src_canon == shared_canon || !src_canon.starts_with(&shared_canon) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("共享资产目录越界: {}", src.display()),
                    };
                }
                ro_mounts.push(MountSpec {
                    source: src_canon.to_string_lossy().into_owned(),
                    target: format!("/mnt/rongos/{asset}"),
                });
            }
        }

        let workflow_line = from_workflow.then_some(line.as_deref().unwrap_or("main"));
        let space_allowed = match self.dispatch_slots(space_id, &mut profile, workflow_line) {
            Ok(v) => v,
            Err(err) => return err,
        };
        let resolved = self.tools.resolve_for_role(&profile, space_allowed.as_ref());
        let resolved_slots: Vec<String> = resolved.iter().map(|p| p.slot.clone()).collect();
        // 派发时刻的"槽位 → 插件"快照：绑进授权后，热替换不会把在跑的 Agent 挪到新插件上
        let bound: BTreeMap<String, ToolPlugin> =
            resolved.iter().map(|p| (p.slot.clone(), (*p).clone())).collect();
        let bound_metadata: BTreeMap<String, AppPluginMetadata> = resolved
            .iter()
            .filter_map(|p| self.tools.app_metadata_for_slot(&p.slot).cloned().map(|metadata| (p.slot.clone(), metadata)))
            .collect();
        let resolved_tools: Vec<String> = resolved
            .into_iter()
            .map(|p| format!("{}@{}", p.slot, p.id))
            .collect();

        let mut labels = BTreeMap::new();
        labels.insert("rongos.space".into(), space_id.to_string());
        labels.insert("rongos.stage".into(), profile.stage.as_label().to_string());
        labels.insert("rongos.role".into(), role.as_label().to_string());
        labels.insert("rongos.line".into(), line.unwrap_or_else(|| "main".into()));
        if let Err(msg) = abi::validate_labels(&labels) {
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }

        let mut args = vec![
            "--workspace".into(),
            workspace_canon.to_string_lossy().into_owned(),
            "--role".into(),
            role.as_label().to_string(),
        ];
        if let Some(ref sock) = self.tool_proxy_sock {
            args.push("--tool-proxy".into());
            args.push(sock.clone());
        }
        if profile.allow_exec {
            args.push("--allow-exec".into());
        }
        args.push("--".into());
        args.push(prompt.to_string());

        let bundle_path = self
            .worker_bundle_override
            .clone()
            .unwrap_or(profile.bundle_path);
        let spec = AgentSpec {
            bundle_path,
            parent: 0,
            quota: effective_quota,
            inherit: false,
            priority: 0,
            args,
            labels,
            ro_mounts,
        };
        match self.runtime.spawn(&spec) {
            Ok(aid) => {
                if let Err(failure) = self.grant_tools(aid, resolved_slots, workspace_canon, bound, bound_metadata) {
                    // 派发失败：已起跑的 Agent 没有工单认领也没有授权，收回它，
                    // 不留控制面不认识的孤儿（aid 0 在 agentd 里查无此人，回收是空操作）。
                    if let Err(e) = self.runtime.kill_tree(aid) {
                        eprintln!("factoryd: 派发失败后回收 aid={aid} 失败: {e}");
                    }
                    return match failure {
                        GrantFailure::Invalid(msg) => {
                            eprintln!("factoryd: 工具授权未通过校验，aid={aid}: {msg}");
                            FactoryResponse::Err { code: abi::EINVAL, message: msg }
                        }
                        GrantFailure::Persist(msg) => {
                            FactoryResponse::Err { code: abi::EIO, message: msg }
                        }
                    };
                }
                FactoryResponse::Dispatched { aid, effective_quota, resolved_tools }
            }
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
        }
    }

    fn workflow_create(
        &mut self,
        id: String,
        space_id: String,
        title: String,
        description: String,
        workspace: String,
        line: Option<String>,
        author: &str,
    ) -> FactoryResponse {
        let line_val = line.unwrap_or_else(|| "main".into());
        let prompt = format!("[项目管理态] 需求工单 {id}: {title} — {description}");
        let aid = match self.dispatch_task(
            &space_id,
            primary_role_for_stage(Stage::ProjectMgmt),
            &workspace,
            &prompt,
            None,
            Some(line_val.clone()),
            true,
        ) {
            FactoryResponse::Dispatched { aid, .. } => aid,
            err => return err,
        };
        let item = WorkItem {
            id: id.clone(),
            space_id,
            title,
            description,
            workspace,
            line: line_val,
            current_stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid },
            author: author.into(),
            created_at_ms: now_ms(),
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![StageEvent {
                stage: Stage::ProjectMgmt,
                action: "spawn".into(),
                detail: format!("启动 AI 需求助手 aid={aid}"),
                ts_ms: now_ms(),
            }],
            last_exit: None,
        };
        if let Err(msg) = self.workflows.create(item.clone()) {
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowCreate(item.clone())) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        self.watch_stage_agent(&id, aid);
        FactoryResponse::Workflow(item)
    }

    fn workflow_pause_for_gate(&mut self, id: &str, gate_reason: String) -> FactoryResponse {
        let (aid, stage) = match self.workflows.get(id) {
            Some(w) => match w.status {
                WorkItemStatus::Running { aid } => (aid, w.current_stage),
                ref other => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("仅 Running 工单可进入审批门禁，当前 {other:?}"),
                    };
                }
            },
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        let outcome = match self.stage_outcome(id, aid) {
            Ok(o) => o,
            Err(msg) => return FactoryResponse::Err { code: abi::EIO, message: msg },
        };
        match outcome {
            StageOutcome::Running => {}
            ref other => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("在途挂起只对运行中的阶段 Agent 有效，aid={aid} 当前 {other:?}；已退出的阶段请用 WorkflowAdvance 进入出口门禁"),
                };
            }
        }
        if let Err(msg) = self.runtime.suspend(aid, true) {
            return FactoryResponse::Err { code: abi::EINVAL, message: format!("DEEP 挂起失败: {msg}") };
        }
        let status = WorkItemStatus::AwaitingApproval {
            aid,
            gate_reason: gate_reason.clone(),
        };
        let event = StageEvent {
            stage,
            action: "gate_pause_deep".into(),
            detail: format!("aid={aid} 已 DEEP 挂起待审: {gate_reason}"),
            ts_ms: now_ms(),
        };
        let item = self.workflows.get_mut(id).unwrap();
        item.status = status.clone();
        item.history.push(event.clone());
        let out = item.clone();
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status,
            event,
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        FactoryResponse::Workflow(out)
    }
    fn token_add(&mut self, actor: &str, role: ActorRole) -> FactoryResponse {
        let ok_name = !actor.is_empty()
            && actor.len() <= 64
            && actor
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok_name {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("令牌 actor 非法: {actor:?}"),
            };
        }
        let Some(path) = self.tokens_path.clone() else {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: "未配置令牌文件路径（RONGOS_FACTORY_TOKENS）".into(),
            };
        };
        let token = match auth::generate_token() {
            Ok(t) => t,
            Err(e) => return FactoryResponse::Err { code: abi::EINVAL, message: e },
        };
        // 先在副本上插入并写盘，成功后再替换内存中的表
        let mut next = self.tokens.clone();
        if let Err(e) = next.insert(&token, actor.to_string(), role).and_then(|()| next.save(&path)) {
            return FactoryResponse::Err { code: abi::EINVAL, message: e };
        }
        self.tokens = next;
        FactoryResponse::Token { token }
    }

    fn workflow_approve_gate(&mut self, id: &str, approver: &str, approver_role: ActorRole) -> FactoryResponse {
        let (aid, stage) = match self.workflows.get(id) {
            Some(w) => match w.status {
                WorkItemStatus::AwaitingApproval { aid, .. } => (aid, w.current_stage),
                ref other => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("仅 AwaitingApproval 工单可审批放行，当前 {other:?}"),
                    };
                }
            },
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        let outcome = match self.stage_outcome(id, aid) {
            Ok(o) => o,
            Err(msg) => return FactoryResponse::Err { code: abi::EIO, message: msg },
        };
        let resumed = match outcome {
            StageOutcome::Suspended => {
                if let Err(msg) = self.runtime.resume(aid) {
                    return FactoryResponse::Err { code: abi::EINVAL, message: format!("DEEP 恢复失败: {msg}") };
                }
                true
            }
            StageOutcome::Exited(ex) if exit_is_ok(&ex) => {
                if let Err(err) = self.preflight_next_stage(id) {
                    return err;
                }
                false
            }
            StageOutcome::Exited(ex) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "阶段 Agent aid={} 异常退出（code={:?}, signal={:?}, reason={:?}），不可放行，请驳回",
                        ex.aid, ex.code, ex.signal, ex.reason
                    ),
                };
            }
            StageOutcome::Running => {
                return FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("阶段 Agent aid={aid} 仍在运行（挂起尚未生效），暂不能审批"),
                };
            }
            StageOutcome::Unknown => {
                return FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("无法确认阶段 Agent aid={aid} 的退出状态，请驳回"),
                };
            }
        };
        // 05.3 岗位会签台账：以 QA 岗位完成独立签署时登记（主体、岗位、时间、对象）。
        // 先落 WAL（快照副本重放校验）再改内存；校验失败拒绝本次请求不停机，
        // 落盘失败已停机。Admin 不是成员关系主体，不产生岗位会签条目。
        let countersign = self.qa_countersign(id, approver);
        if let Some(record) = &countersign {
            if let Err((code, message)) = self.append_countersign(record) {
                return FactoryResponse::Err { code, message };
            }
        }
        let event = StageEvent {
            stage,
            action: "gate_approved".into(),
            detail: if resumed {
                format!("审批人 {approver} 放行，已 resume aid={aid}（在途挂起）")
            } else {
                format!("审批人 {approver} 放行阶段 {stage:?}（出口门禁）")
            },
            ts_ms: now_ms(),
        };
        if let Some(item) = self.workflows.get_mut(id) {
            item.status = WorkItemStatus::Running { aid };
            item.history.push(event.clone());
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status: WorkItemStatus::Running { aid },
            event,
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Some(record) = &countersign {
            let action = if stage == Stage::OpsMaintain {
                Action::ApproveOpsGate
            } else {
                Action::ApproveDesignGate
            };
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: approver.into(),
                actor_role: Some(approver_role),
                action,
                target: format!("gate:{id}"),
                allowed: true,
                reason: format!(
                    "{}: 审批人 {approver} 以岗位 {} 完成空间 {} 门禁 {id} 的独立会签（对象 {}）",
                    AUDIT_LABEL_INDEPENDENT_QA, record.post, record.space_id, record.object
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        if resumed {
            return FactoryResponse::Workflow(self.workflows.get(id).unwrap().clone());
        }
        self.advance_to_next(id, aid)
    }

    /// 审批人若在该工单空间在岗担任 QA 岗位，返回待登记的会签记录（否则 `None`）
    fn qa_countersign(&self, id: &str, approver: &str) -> Option<CountersignRecord> {
        let w = self.workflows.get(id)?;
        let now = now_secs();
        let post = self
            .memberships
            .active_memberships(&w.space_id, now)
            .into_iter()
            .find(|record| record.principal == approver && record.post == QA_POST)
            .map(|record| record.post.clone())?;
        Some(CountersignRecord {
            principal: approver.to_string(),
            post,
            space_id: w.space_id.clone(),
            object: id.to_string(),
            ts_ms: now_ms(),
        })
    }

    /// 会签台账追加：先落 WAL，再改内存（沿 `grant_tools` 惯例）。
    /// 校验不过返回 `EINVAL`（本次请求未落盘、不停机）；落盘失败已停机，返回 `EIO`。
    fn append_countersign(&mut self, record: &CountersignRecord) -> Result<(), (u16, String)> {
        let op = FactoryWalOp::CountersignAppend(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return Err((abi::EINVAL, format!("会签记录未通过校验，未落盘: {msg}")));
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return Err((abi::EIO, msg));
        }
        self.countersigns
            .append(record.clone())
            .map_err(|msg| (abi::EINVAL, msg))
    }

    /// 07.1 模板注册/更新：沿 `grant_tools` 惯例——先在快照副本上重放这条记录过入库校验
    /// （悬空边、无上限回环等；与重启后的 WAL 重放同一套校验），再落 WAL，最后改内存。
    /// 校验失败只拒本次请求（未落盘、不停机）；落盘失败已停机。
    fn template_register(&mut self, template: WorkflowTemplate) -> FactoryResponse {
        let op = FactoryWalOp::TemplateRegister(template.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("流程模板未通过入库校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // 入库校验只取决于模板内容（确定性），副本上已通过；防御性显式失败而不是吞掉
        match self.templates.register(template) {
            Ok(stored) => FactoryResponse::Template(stored),
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
        }
    }

    /// 07.1 模板实例落盘：先快照副本重放过 `TemplateInstance::validate`（与重启后
    /// WAL 重放同一套校验），再落 WAL；校验失败只拒本次请求，落盘失败已停机。
    fn persist_template_instance_op(&mut self, op: FactoryWalOp) -> Result<(), (u16, String)> {
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return Err((abi::EINVAL, format!("模板实例未通过校验，未落盘: {msg}")));
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return Err((abi::EIO, msg));
        }
        Ok(())
    }

    /// 把实例新产生的引擎审计同步进 daemon 审计流（9.05 从系统可观测）；
    /// 写审计失败沿 05.3 停机策略（`record_audit` 内部已停机）。
    fn record_instance_audits(&mut self, audits: &[GovernanceAudit]) -> Result<(), String> {
        for audit in audits {
            if let Err(e) = self.record_audit(audit.clone()) {
                return Err(e);
            }
        }
        Ok(())
    }

    /// 07.1 从模板版本创建实例：模板缺失 ESRCH；校验不过 EINVAL 不落盘；
    /// WAL-first 后进内存。提交人取认证调用方（审批节点 `may_sign` 的比对对象）。
    fn template_instance_start(
        &mut self,
        instance_id: &str,
        template_id: &str,
        version: &str,
        author: &str,
    ) -> FactoryResponse {
        let Some(template) = self.templates.get(template_id, version).cloned() else {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("流程模板不存在: {template_id}@{version}"),
            };
        };
        let inst = match TemplateInstance::start(template, instance_id, author, now_ms()) {
            Ok(inst) => inst,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        if let Err((code, message)) =
            self.persist_template_instance_op(FactoryWalOp::TemplateInstanceStart(inst.clone()))
        {
            return FactoryResponse::Err { code, message };
        }
        self.template_instances.insert(inst.instance_id.clone(), inst.clone());
        FactoryResponse::TemplateInstance(inst)
    }

    /// 07.1 实例节点驱动：在克隆副本上推进引擎；拒绝时也要把新产生的审计（如重复回调）
    /// 同步进审计流但不落盘状态；成功后 WAL-first 持久化状态并同步审计。
    fn template_instance_step(
        &mut self,
        instance_id: &str,
        op: TemplateNodeOp,
        actor: &str,
    ) -> FactoryResponse {
        let Some(mut inst) = self.template_instances.get(instance_id).cloned() else {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("模板实例不存在: {instance_id}"),
            };
        };
        let before = inst.audits.len();
        let now = now_ms();
        // 07.2：完成回调/审批放行可能把步骤推进到 Completed——那是业务结果与
        // 待发事件同事务落盘（WorkflowEventCommit）的时刻；重试与超时巡检不产生事件。
        // 07.3：观测触发与变更重开也不是完成（不产生事件），走 TemplateInstanceState
        let done_step: Option<&str> = match op {
            TemplateNodeOp::Complete(step) | TemplateNodeOp::Approve(step) => Some(step),
            TemplateNodeOp::Retry(_)
            | TemplateNodeOp::Observe(_)
            | TemplateNodeOp::Change(_)
            | TemplateNodeOp::Tick => None,
        };
        let outcome: Result<bool, String> = match op {
            TemplateNodeOp::Complete(step) => inst.complete_node(step, now, actor).map(|_| true),
            TemplateNodeOp::Retry(step) => inst.retry_node(step, now, actor).map(|_| true),
            TemplateNodeOp::Approve(step) => inst.approve_node(step, now, actor).map(|_| true),
            TemplateNodeOp::Observe(step) => inst.observe_node(step, now, actor).map(|_| true),
            TemplateNodeOp::Change(step) => inst.change_node(step, now, actor).map(|_| true),
            TemplateNodeOp::Tick => Ok(!inst.check_timeouts(now, actor).is_empty()),
        };
        let changed = match outcome {
            Ok(changed) => changed,
            Err(msg) => {
                if let Err(e) = self.record_instance_audits(&inst.audits[before..]) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                return FactoryResponse::Err { code: abi::EINVAL, message: msg };
            }
        };
        if changed {
            let finished = done_step.is_some_and(|step| {
                matches!(
                    inst.nodes.get(step).map(|ni| &ni.status),
                    Some(TemplateNodeStatus::Completed)
                )
            });
            if finished {
                // 步骤完成的业务结果与其待发事件一次 WAL 事务落盘
                let step = done_step.expect("finished 蕴含 done_step");
                match self.build_internal_event(&inst, step, actor) {
                    Ok(event) => {
                        if let Err((code, message)) =
                            self.persist_workflow_event_op(FactoryWalOp::WorkflowEventCommit {
                                instance: inst.clone(),
                                event: event.clone(),
                            })
                        {
                            return FactoryResponse::Err { code, message };
                        }
                        if let Err(msg) = self.events.commit(event) {
                            return FactoryResponse::Err {
                                code: abi::EINVAL,
                                message: format!("事件落盘后内存提交失败（内部不一致）: {msg}"),
                            };
                        }
                    }
                    Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
                }
            } else if let Err((code, message)) =
                self.persist_template_instance_op(FactoryWalOp::TemplateInstanceState(inst.clone()))
            {
                return FactoryResponse::Err { code, message };
            }
            self.template_instances.insert(inst.instance_id.clone(), inst.clone());
        }
        if let Err(e) = self.record_instance_audits(&inst.audits[before..]) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::TemplateInstance(inst)
    }

    /// 07.2 事件提交落盘（快照副本重放同校验后 append）：与 `persist_template_instance_op`
    /// 同一惯例——先在快照副本上重放这条记录过同事务校验（事件幂等/因果 + 实例校验，
    /// 与重启后 WAL 重放一致），再落 WAL；校验失败只拒本次请求，落盘失败已停机。
    fn persist_workflow_event_op(&mut self, op: FactoryWalOp) -> Result<(), (u16, String)> {
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return Err((abi::EINVAL, format!("事件提交未通过校验，未落盘: {msg}")));
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return Err((abi::EIO, msg));
        }
        Ok(())
    }

    /// 07.3 订阅者游标确认（保留水位）：沿 `template_register` 惯例——先在快照副本上
    /// 重放 `EventCursorConfirm` 过同一校验（订阅者标识、游标只增不减且不超过最新
    /// 序号；确认与裁剪对 WAL 重放是确定性的），再落 WAL，最后改内存。校验失败只拒
    /// 本次请求，落盘失败已停机。返回推进后的保留水位。
    fn workflow_event_confirm(&mut self, subscriber: &str, cursor: u64) -> FactoryResponse {
        let op = FactoryWalOp::EventCursorConfirm { subscriber: subscriber.to_string(), cursor };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("订阅游标确认未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // 校验只取决于游标确认本身（确定性），副本上已通过；防御性显式失败而不是吞掉
        match self.events.confirm(subscriber, cursor) {
            Ok(watermark) => FactoryResponse::EventRetention { watermark },
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
        }
    }

    /// 06.1 需求集导入（3.01/6.05 数据面）：拆分在 core 确定性完成；同（组织+需求集+
    /// 来源+版本）重复导入不重建需求——回放原结果（`replayed` 审计，条目确认状态与
    /// 专家报告全部保持），同键异文冲突拒绝（`digest-conflict` 审计）；同来源新版本
    /// 走变更路径数据入口（旧版本留存，两代可追溯）。WAL-first：快照副本重放同校验
    /// 后落盘，校验失败只拒本次请求，落盘失败停机。
    fn requirement_import(
        &mut self,
        organization: &str,
        space_id: &str,
        set_id: &str,
        rev: u64,
        source_id: &str,
        source_anchor: &str,
        source_text: &str,
        items: &[ItemPlan],
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        if self.spaces.get(space_id).is_none() {
            return FactoryResponse::Err { code: abi::ESRCH, message: format!("空间不存在: {space_id}") };
        }
        // 组织与空间所属组织一致（数据一致性不是权限问题，Admin 也不放过）
        if let Ok(Some(space_org)) = self.memberships.organization_of(&self.spaces, space_id) {
            if space_org != organization {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "需求集 {organization}@{set_id}:{rev} 的组织与空间 {space_id} 所属组织 {space_org} 不一致"
                    ),
                };
            }
        }
        let digest = import_digest(
            organization, space_id, set_id, rev, source_id, source_anchor, source_text, items,
        );
        let target = format!("requirement:{organization}@{set_id}:{rev}");
        // 修订谱系绑定空间（F-1）：既有版本属于其他空间时拒绝跨空间导入并留审计
        if let Some((conflict_rev, conflict_space)) =
            self.requirements.lineage_conflict(organization, set_id, space_id)
        {
            let msg = format!(
                "跨空间修订谱系拒绝: 需求集 {organization}@{set_id} 的谱系绑定空间 {conflict_space}（版本 {conflict_rev}），拒绝空间 {space_id} 的修订 {rev}"
            );
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::WorkflowCreate,
                target: target.clone(),
                allowed: false,
                reason: msg.clone(),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }
        match self.requirements.admit_import(organization, set_id, space_id, source_id, rev, &digest) {
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            Ok(ImportAdmission::Conflict { saved_digest }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowCreate,
                    target,
                    allowed: false,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 需求集 {organization}@{set_id}:{rev} 与已导入版本同键异文，冲突拒绝（状态不变）: 已导入 {saved_digest} ≠ 本次 {digest}"
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 需求集 {organization}@{set_id}:{rev} 与已导入版本冲突，拒绝（状态不变）"
                    ),
                }
            }
            Ok(ImportAdmission::Replayed) => {
                let original = self
                    .requirements
                    .get(organization, set_id, rev)
                    .expect("回放的需求集版本必须在")
                    .clone();
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowCreate,
                    target,
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 需求集 {organization}@{set_id}:{rev} 重复导入（来源 {source_id}），回放原结果（条目 {} 条、导入人 {}），不重建需求",
                        original.items.len(),
                        original.importer
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::Requirement(original)
            }
            Ok(ImportAdmission::Fresh) => {
                let record = match build_requirement_set(
                    organization,
                    space_id,
                    set_id,
                    rev,
                    source_id,
                    source_anchor,
                    source_text,
                    items,
                    actor,
                    now_ms(),
                ) {
                    Ok(r) => r,
                    Err(msg) => {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("需求集导入校验失败: {msg}"),
                        }
                    }
                };
                let op = FactoryWalOp::RequirementImport(record.clone());
                let mut snap = self.snapshot();
                if let Err(msg) = snap.apply(&op) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("需求集未通过校验，未落盘: {msg}"),
                    };
                }
                if let Err(msg) = self.wal_append(snap, &op) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
                if let Err(msg) = self.requirements.import(record.clone()) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("需求集落盘后内存导入失败（内部不一致）: {msg}"),
                    };
                }
                FactoryResponse::Requirement(record)
            }
        }
    }

    /// 06.1 条目确认（3.01/6.05）：draft → confirmed，记录确认人；锚点回指原文可
    /// 逐条对照。快照副本重放同校验后落 WAL；校验失败只拒本次，落盘失败停机。
    fn requirement_item_confirm(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        item_id: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        if self.requirements.get(organization, set_id, rev).is_none() {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        }
        let at = now_ms();
        let op = FactoryWalOp::RequirementItemConfirm {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            item_id: item_id.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("条目确认未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        if let Err(msg) = self.requirements.confirm_item(organization, set_id, rev, item_id, actor, at) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("条目落盘后内存确认失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target: format!("requirement:{organization}@{set_id}:{rev}#{item_id}"),
            allowed: true,
            reason: format!(
                "条目确认（06.1 3.01/6.05）：确认人 {actor} 对照原文锚点确认条目 {item_id}"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        let record = self
            .requirements
            .get(organization, set_id, rev)
            .expect("确认后的需求集版本必须在")
            .clone();
        FactoryResponse::Requirement(record)
    }

    /// 06.1 专家报告提交（3.06）：按（需求集版本 × 专家 × 尝试号）单槽幂等——
    /// 新键与报告同 WAL 事务落盘；同摘要回放原结果（`replayed` 审计）；异文冲突
    /// 拒绝（`digest-conflict` 审计）。治理专家的重复/冲突检测结果由服务端对当前
    /// 条目集确定性推导，不采信调用方自带；失败状态（`failure`）显式记录不静默丢弃。
    fn requirement_report_submit(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
        attempt: u32,
        aid: Aid,
        summary: &str,
        failure: Option<&str>,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let Some(record) = self.requirements.get(organization, set_id, rev).cloned() else {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        };
        if aid == 0 {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("专家 {} 的报告提交 aid 不能为 0", specialist.as_label()),
            };
        }
        let findings = if specialist == ReqSpecialist::Governance {
            detect_findings(&record.items)
        } else {
            Vec::new()
        };
        let digest = report_digest(specialist, organization, set_id, rev, attempt, summary, failure);
        let target = format!(
            "req-report:{organization}@{set_id}:{rev}:{}:{attempt}",
            specialist.as_label()
        );
        match self.requirements.admit_report(organization, set_id, rev, specialist, attempt, &digest) {
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            Ok(ReportAdmission::Conflict { saved_digest }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target,
                    allowed: false,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 专家 {} 对需求集 {organization}@{set_id}:{rev} 的报告尝试号 {attempt} 与同槽已提交摘要冲突（同号异文，冲突拒绝，状态不变）: 已提交 {saved_digest} ≠ 本次 {digest}",
                        specialist.as_label()
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 专家 {} 尝试号 {attempt} 的报告与同槽已提交摘要冲突，拒绝（状态不变）",
                        specialist.as_label()
                    ),
                }
            }
            Ok(ReportAdmission::Replay { report }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target,
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 专家 {} 对需求集 {organization}@{set_id}:{rev} 的报告（尝试号 {attempt}）命中同槽已提交摘要，回放原结果（原提交 aid {}，摘要 {}），不重复记录",
                        specialist.as_label(),
                        report.aid,
                        report.digest
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                let slot = self
                    .requirements
                    .report_slot(organization, set_id, rev, specialist)
                    .expect("回放的报告槽必须在");
                FactoryResponse::RequirementReport { status: RequirementReportStatus::Replayed, slot }
            }
            Ok(ReportAdmission::Fresh) => {
                let rec = ReportRecord {
                    attempt,
                    digest,
                    aid,
                    summary: summary.to_string(),
                    failure: failure.map(str::to_string),
                    findings,
                };
                let op = FactoryWalOp::RequirementReportSubmit {
                    organization: organization.into(),
                    set_id: set_id.into(),
                    rev,
                    specialist,
                    record: rec.clone(),
                };
                let mut snap = self.snapshot();
                if let Err(msg) = snap.apply(&op) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("专家报告未通过校验，未落盘: {msg}"),
                    };
                }
                if let Err(msg) = self.wal_append(snap, &op) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
                if let Err(msg) = self.requirements.record_report(organization, set_id, rev, specialist, rec.clone()) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("报告落盘后内存提交失败（内部不一致）: {msg}"),
                    };
                }
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target,
                    allowed: true,
                    reason: match failure {
                        Some(reason) => format!(
                            "专家报告提交（06.1 3.06）：专家 {}（独立 aid {aid}）对需求集 {organization}@{set_id}:{rev} 的尝试号 {attempt} 显式失败（不静默丢弃）: {reason}",
                            specialist.as_label()
                        ),
                        None => format!(
                            "专家报告提交（06.1 3.06）：专家 {}（独立 aid {aid}）对需求集 {organization}@{set_id}:{rev} 提交尝试号 {attempt} 的结果摘要",
                            specialist.as_label()
                        ),
                    },
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                let slot = self
                    .requirements
                    .report_slot(organization, set_id, rev, specialist)
                    .expect("提交后的报告槽必须在");
                FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, slot }
            }
        }
    }

    /// 06.1 专家报告驳回（3.06）：仅该专家槽尝试号递增重做，另两份报告与已确认条目
    /// 不动；驳回记录裁决人与原因，被驳回报告进历史（审计 + 持久化状态可追溯，
    /// 不依赖内存态）。快照副本重放同校验后落 WAL。
    fn requirement_report_reject(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
        reason: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        if reason.trim().is_empty() {
            return FactoryResponse::Err { code: abi::EINVAL, message: "报告驳回原因不能为空".into() };
        }
        if self.requirements.get(organization, set_id, rev).is_none() {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        }
        let at = now_ms();
        let op = FactoryWalOp::RequirementReportReject {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            specialist,
            adjudicator: actor.into(),
            reason: reason.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("报告驳回未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let rejected = match self.requirements.reject_report(organization, set_id, rev, specialist, actor, reason, at) {
            Ok(rejected) => rejected,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("报告落盘后内存驳回失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::RejectGate,
            target: format!("req-report:{organization}@{set_id}:{rev}:{}", specialist.as_label()),
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_REQ_REPORT_REJECTED}: 裁决人 {actor} 驳回专家 {} 对需求集 {organization}@{set_id}:{rev} 的报告（尝试号 {}），仅该专家槽以更高尝试号重做: {reason}",
                specialist.as_label(),
                rejected.report.attempt
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        let record = self
            .requirements
            .get(organization, set_id, rev)
            .expect("驳回后的需求集版本必须在")
            .clone();
        FactoryResponse::Requirement(record)
    }

    /// 06.2 人工裁决：治理列出的重复/冲突对由认证调用方裁定——结果入台账、内嵌双方
    /// 原文差异、扣减未决计数。WAL-first：快照副本重放同校验后落盘；校验失败只拒
    /// 本次请求，落盘失败停机。
    fn requirement_adjudicate(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        left: &str,
        right: &str,
        outcome: AdjudicationOutcome,
        reason: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("requirement:{organization}@{set_id}:{rev}#{left}|{right}");
        let at = now_ms();
        let op = FactoryWalOp::RequirementAdjudicate {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            left: left.into(),
            right: right.into(),
            outcome,
            adjudicator: actor.into(),
            reason: reason.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("人工裁决未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let decided = match self.requirements.adjudicate(organization, set_id, rev, left, right, outcome, actor, reason, at) {
            Ok(decided) => decided,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("裁决落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed: true,
            reason: format!(
                "人工裁决（06.2 3.02/3.06）：裁决人 {actor} 对条目对 {left}/{right} 裁定为 {:?}（{}）；未决冲突扣减至 {} 对，原文差异随裁决记录保留",
                decided.outcome,
                decided
                    .kinds
                    .iter()
                    .map(|k| match k {
                        FindingKind::Duplicate => "重复",
                        FindingKind::Conflict => "冲突",
                    })
                    .collect::<Vec<_>>()
                    .join("/"),
                self.requirements
                    .get(organization, set_id, rev)
                    .map(|r| r.open_findings().len())
                    .unwrap_or(0),
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        let record = self
            .requirements
            .get(organization, set_id, rev)
            .expect("裁决后的需求集版本必须在")
            .clone();
        FactoryResponse::Requirement(record)
    }

    /// 06.2 基线冻结：取当前 rev、来源锚点、未决冲突数与三份报告版本位过
    /// `baseline::freezable` 纯谓词——为真才落基线（`three-reports` 审计）；为假拒绝
    /// （`open-conflict` 审计，错误含未决数与缺失项标识）。WAL-first。
    fn requirement_freeze(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("requirement:{organization}@{set_id}:{rev}");
        // 闸门前置（只读，不落状态）：freezable 为假 → open-conflict 审计后拒绝
        let Some(record) = self.requirements.get(organization, set_id, rev) else {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        };
        if record.frozen.is_none() && !record.freezable() {
            let reason = format!(
                "{AUDIT_LABEL_REQ_OPEN_CONFLICT}: 未裁决冲突或报告缺份/异版，拒绝冻结 {organization}@{set_id}:{rev}: {}",
                record.freeze_blockers()
            );
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ApproveDesignGate,
                target,
                allowed: false,
                reason: reason.clone(),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
            return FactoryResponse::Err { code: abi::EINVAL, message: reason };
        }
        let at = now_ms();
        let op = FactoryWalOp::RequirementFreeze {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            frozen_by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("基线冻结未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let baseline = match self.requirements.freeze_baseline(organization, set_id, rev, actor, at) {
            Ok(baseline) => baseline,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("基线落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_REQ_FROZEN}: 三份同版报告通过后批准冻结 {organization}@{set_id}:{rev} 为基线 {}（冻结人 {actor}）；报告快照: {}",
                baseline.baseline_id,
                baseline
                    .reports
                    .iter()
                    .map(|s| format!("{}#{}({})", s.specialist.as_label(), s.attempt, s.digest))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        // 06.3 重新签署闭环：该版本的变更已确认时，冻结即闭环 revised（归档标签 revised）
        let revised = match self.changes.note_revised(&self.requirements, organization, set_id, rev, actor, at) {
            Ok(closed) => closed,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("基线落盘后变更闭环判定失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Some(closed) = &revised {
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ApproveDesignGate,
                target: format!("req-change:{organization}@{set_id}:{rev}"),
                allowed: true,
                reason: format!(
                    "{AUDIT_LABEL_REQ_REVISED}: 需求集 {organization}@{set_id}:{rev} 重新评审通过并冻结为基线（重新签署完成）：变更（上一版 {}，{} 条变更条目）闭环 revised，旧版本留存、旧批准失效留痕",
                    closed.prev_rev,
                    closed.changes.len()
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        let record = self
            .requirements
            .get(organization, set_id, rev)
            .expect("冻结后的需求集版本必须在")
            .clone();
        FactoryResponse::Requirement(record)
    }

    /// 06.2 里程碑排期：已冻结基线条目按迭代容量确定性装包，超量项回需求池（显式
    /// 记录回池原因）。WAL-first；排期与回池入审计。
    #[allow(clippy::too_many_arguments)]
    fn milestone_schedule(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        milestone_id: &str,
        iteration: &str,
        release: &str,
        capacity: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let op = FactoryWalOp::MilestoneSchedule {
            milestone_id: milestone_id.into(),
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            iteration: iteration.into(),
            release: release.into(),
            capacity,
            planner: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("里程碑排期未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let (milestone, returned) = match self.plans.schedule_milestone(
            &self.requirements,
            organization,
            set_id,
            rev,
            milestone_id,
            iteration,
            release,
            capacity,
            actor,
            at,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("里程碑落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target: format!("milestone:{milestone_id}"),
            allowed: true,
            reason: if returned.is_empty() {
                format!(
                    "里程碑排期（06.2 3.04/1.03）：{actor} 把基线 {} 的 {} 个条目装入里程碑 {milestone_id}（迭代 {iteration}，发布基线 {release}，容量 {capacity}，已装 {}）",
                    milestone.baseline_id,
                    milestone.item_ids.len(),
                    milestone.planned_capacity
                )
            } else {
                format!(
                    "里程碑排期（06.2 3.04/1.03）：{actor} 把基线 {} 的 {} 个条目装入里程碑 {milestone_id}（迭代 {iteration}，发布基线 {release}，容量 {capacity}，已装 {}）；超量回池 {} 项（{POOL_REASON_CAPACITY}）: {}",
                    milestone.baseline_id,
                    milestone.item_ids.len(),
                    milestone.planned_capacity,
                    returned.len(),
                    returned.iter().map(|p| p.item_id.as_str()).collect::<Vec<_>>().join("、")
                )
            },
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::MilestoneScheduled { milestone, returned }
    }

    /// 06.2 文档草案生成：服务端从冻结基线确定性重建可回链草案（每段携带来源条目
    /// ID）。WAL-first；生成入审计。
    fn requirement_draft_generate(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let op = FactoryWalOp::RequirementDraftGenerate {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("文档草案生成未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let draft = match self.plans.generate_draft(&self.requirements, organization, set_id, rev, at) {
            Ok(draft) => draft,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("草案落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target: format!("req-draft:{organization}@{set_id}:{rev}"),
            allowed: true,
            reason: format!(
                "文档草案生成（06.2 3.03）：{actor} 从基线 {} 确定性重建 {} 段可回链草案（每段携带来源条目 ID）",
                draft.baseline_id,
                draft.sections.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Draft(draft)
    }

    /// 06.2 文档草案签发：缺项阻止签发（基线中有批准条目在草案中无对应段 → 拒绝，
    /// 显式列出缺项条目 ID；回链不可核拒绝）。WAL-first；签发入审计。
    fn requirement_draft_issue(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        sections: &[DraftSection],
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("req-draft:{organization}@{set_id}:{rev}");
        // 缺项/回链闸门前置（只读，不落状态）：拒绝路径不写 WAL
        let Some(record) = self.requirements.get(organization, set_id, rev) else {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        };
        let Some(baseline) = record.frozen.as_ref() else {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("需求集 {organization}@{set_id}:{rev} 未冻结为基线，无批准条目可签发"),
            };
        };
        let mut covered: Vec<&str> = Vec::new();
        for section in sections {
            match record.items.iter().find(|i| i.item_id == section.item_id) {
                None => {
                    let reason = format!(
                        "回链不可核: 草案段 {} 不属于基线 {} 的任何批准条目，拒绝签发",
                        section.item_id, baseline.baseline_id
                    );
                    if let Err(e) = self.record_audit(GovernanceAudit {
                        actor: actor.into(),
                        actor_role: Some(role),
                        action: Action::ApproveDesignGate,
                        target,
                        allowed: false,
                        reason: reason.clone(),
                    }) {
                        return FactoryResponse::Err { code: abi::EIO, message: e };
                    }
                    return FactoryResponse::Err { code: abi::EINVAL, message: reason };
                }
                Some(item) => {
                    if section.text != item.text || section.acceptance != item.acceptance {
                        let reason = format!(
                            "回链不可核: 草案段 {} 与基线条目不一致（文本或验收被改动），拒绝签发",
                            section.item_id
                        );
                        if let Err(e) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action: Action::ApproveDesignGate,
                            target,
                            allowed: false,
                            reason: reason.clone(),
                        }) {
                            return FactoryResponse::Err { code: abi::EIO, message: e };
                        }
                        return FactoryResponse::Err { code: abi::EINVAL, message: reason };
                    }
                    if covered.contains(&section.item_id.as_str()) {
                        let reason = format!(
                            "回链不可核: 草案段 {} 重复出现（一条目一段），拒绝签发",
                            section.item_id
                        );
                        if let Err(e) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action: Action::ApproveDesignGate,
                            target,
                            allowed: false,
                            reason: reason.clone(),
                        }) {
                            return FactoryResponse::Err { code: abi::EIO, message: e };
                        }
                        return FactoryResponse::Err { code: abi::EINVAL, message: reason };
                    }
                    covered.push(section.item_id.as_str());
                }
            }
        }
        let missing: Vec<String> = record
            .items
            .iter()
            .filter(|item| !covered.contains(&item.item_id.as_str()))
            .map(|item| item.item_id.clone())
            .collect();
        if !missing.is_empty() {
            let reason = format!(
                "缺项阻止签发: 基线 {} 有批准条目在草案中无对应段，拒绝签发: {}",
                baseline.baseline_id,
                missing.join("、")
            );
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ApproveDesignGate,
                target,
                allowed: false,
                reason: reason.clone(),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
            return FactoryResponse::Err { code: abi::EINVAL, message: reason };
        }
        let at = now_ms();
        let op = FactoryWalOp::RequirementDraftIssue {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            sections: sections.to_vec(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("文档草案签发未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let draft = match self.plans.issue_draft(&self.requirements, organization, set_id, rev, sections, actor, at) {
            Ok(draft) => draft,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("签发落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "文档草案签发（06.2 3.03）：签发人 {actor} 对基线 {} 的 {} 段草案签发（缺项闸门通过）",
                draft.baseline_id,
                draft.sections.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Draft(draft)
    }

    /// 06.2 版本计划生成：由迭代（里程碑）生成——里程碑条目按角色生成派发项，两组
    /// 并行分派（按两组剩余容量择组，确定性）。WAL-first；生成入审计。
    #[allow(clippy::too_many_arguments)]
    fn requirement_version_plan(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        milestone_id: &str,
        plan_id: &str,
        dispatch_role: &str,
        group_capacity: [u64; 2],
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let op = FactoryWalOp::RequirementVersionPlan {
            plan_id: plan_id.into(),
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            milestone_id: milestone_id.into(),
            role: dispatch_role.into(),
            group_capacity,
            planner: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("版本计划未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let plan = match self.plans.build_version_plan(
            &self.requirements,
            organization,
            set_id,
            rev,
            milestone_id,
            plan_id,
            dispatch_role,
            group_capacity,
            actor,
            at,
        ) {
            Ok(plan) => plan,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("版本计划落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target: format!("plan:{plan_id}"),
            allowed: true,
            reason: format!(
                "版本计划生成（06.2 6.03/3.04）：{actor} 由里程碑 {milestone_id}（迭代 {}，发布基线 {}）按角色 {dispatch_role} 生成 {} 个派发项，两组并行（容量 [{},{}]，分组 {}）",
                plan.iteration,
                plan.release,
                plan.entries.len(),
                group_capacity[0],
                group_capacity[1],
                plan.entries
                    .iter()
                    .map(|e| format!("{}→组{}", e.item_id, e.group))
                    .collect::<Vec<_>>()
                    .join("、")
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Plan(plan)
    }

    /// 06.2 派发项状态更新：锁定（显式设置/解除，重排保留）、故障（记录历史并按
    /// 剩余容量/顺序重排，锁定项不动）、阻塞（回计划表，显式状态与记录）。
    /// WAL-first；三类更新入审计。
    fn requirement_dispatch_update(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        plan_id: &str,
        item_id: &str,
        action: DispatchAction,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let op = FactoryWalOp::RequirementDispatchUpdate {
            organization: organization.into(),
            set_id: set_id.into(),
            rev,
            plan_id: plan_id.into(),
            item_id: item_id.into(),
            action: action.clone(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("派发项更新未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let plan = match self.plans.dispatch_update(organization, set_id, rev, plan_id, item_id, action.clone(), at) {
            Ok(plan) => plan,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("派发项落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        let detail = match &action {
            DispatchAction::Lock(locked) => format!(
                "人工锁定（06.2 3.04）：{actor} {}派发项 {item_id} 的锁定标志（重排保留锁定项）",
                if *locked { "设置" } else { "解除" },
            ),
            DispatchAction::Fail { reason } => format!(
                "故障重排（06.2 3.04）：派发项 {item_id} 故障（{reason}），按剩余容量/顺序重排未锁定项（人工锁定项不动），故障历史显式记录",
            ),
            DispatchAction::Block { reason } => format!(
                "阻塞回计划表（06.2 6.03）：派发项 {item_id} 标记阻塞（{reason}），回计划表显式记录，不静默丢弃",
            ),
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target: format!("plan:{plan_id}#{item_id}"),
            allowed: true,
            reason: format!("{detail}；计划 {plan_id} 现状: {}", {
                plan.entries
                    .iter()
                    .map(|e| {
                        format!(
                            "{}[组{}{}{}]",
                            e.item_id,
                            e.group,
                            if e.locked { "，锁定" } else { "" },
                            if e.blocked.is_some() { "，阻塞" } else { "" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("、")
            }),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Plan(plan)
    }

    /// 06.3 变更分析触发（3.05 第 1/2/3 步）：条目级 diff + 影响闭包（按 kind 分组、
    /// 遗漏标注、深度截断标影响未知）。同键在档回放原结果（`replayed` 审计），不重复
    /// 计算；WAL-first；分析完成入审计（`change-analyzed`）。
    fn requirement_change_analyze(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        max_depth: u32,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("req-change:{organization}@{set_id}:{rev}");
        if self.requirements.get(organization, set_id, rev).is_none() {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        }
        let depth = if max_depth == 0 { DEFAULT_IMPACT_MAX_DEPTH } else { max_depth as usize };
        let at = now_ms();
        match self.changes.admit_analysis(
            &self.requirements,
            &self.plans,
            organization,
            set_id,
            rev,
            None,
            depth,
            actor,
            at,
        ) {
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            Ok(AnalysisAdmission::Replayed(existing)) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target,
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 变更 {organization}@{set_id}:{rev} 的分析已在档（分析人 {} / 时刻 {}），回放原结果，不重复计算",
                        existing.analyzed_by, existing.analyzed_at_ms
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::RequirementChange(existing)
            }
            Ok(AnalysisAdmission::Fresh(record)) => {
                let op = FactoryWalOp::RequirementChangeAnalyze {
                    organization: organization.into(),
                    set_id: set_id.into(),
                    next_rev: rev,
                    max_depth: depth,
                    by: actor.into(),
                    at_ms: at,
                };
                let mut snap = self.snapshot();
                if let Err(msg) = snap.apply(&op) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("变更分析未通过校验，未落盘: {msg}"),
                    };
                }
                if let Err(msg) = self.wal_append(snap, &op) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
                if let Err(msg) = self.changes.record_analysis(record.clone()) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("变更分析落盘后内存写入失败（内部不一致）: {msg}"),
                    };
                }
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target,
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_REQ_CHANGE_ANALYZED}: 变更分析 {organization}@{set_id}:{rev}（上一版 {} → 新版本 {rev}，闭包深度 {depth}）: {} 条变更条目（{}）；影响分组 {}；影响未知 {}；遗漏 {}",
                        record.prev_rev,
                        record.changes.len(),
                        record
                            .changes
                            .iter()
                            .map(|c| format!("{} {}", c.item_id, change_kind_label(&c.kind)))
                            .collect::<Vec<_>>()
                            .join("、"),
                        record
                            .impact
                            .by_group
                            .iter()
                            .map(|(k, v)| format!("{k}={}", v.len()))
                            .collect::<Vec<_>>()
                            .join("/"),
                        if record.impact.unknown.is_empty() {
                            "无".to_string()
                        } else {
                            record.impact.unknown.join("、")
                        },
                        if record.impact.omissions.is_empty() {
                            "无".to_string()
                        } else {
                            record
                                .impact
                                .omissions
                                .iter()
                                .map(|o| format!("{} 缺 {}", o.item_id, o.missing_kind))
                                .collect::<Vec<_>>()
                                .join("、")
                        },
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::RequirementChange(record)
            }
        }
    }

    /// 06.3 变更确认（3.05 第 3/4 步）：接受变更——上一版冻结基线与已签发草案的
    /// 批准态显式失效（影响未知的对象同样不得保留原批准，逐对象入审计）；确认时
    /// 新版本若已冻结（先冻结后确认的次序）即闭环 `revised`。WAL-first（确认与
    /// 闭环判定与重放同一校验）。
    fn requirement_change_confirm(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("req-change:{organization}@{set_id}:{rev}");
        if self.requirements.get(organization, set_id, rev).is_none() {
            return FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("需求集版本不存在: {organization}@{set_id}:{rev}"),
            };
        }
        let at = now_ms();
        let op = FactoryWalOp::RequirementChangeConfirm {
            organization: organization.into(),
            set_id: set_id.into(),
            next_rev: rev,
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("变更确认未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        let confirmed = match self.changes.confirm(
            &mut self.requirements,
            &mut self.plans,
            organization,
            set_id,
            rev,
            actor,
            at,
        ) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("变更确认落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        // 确认时新版本若已冻结（先冻结后确认的次序），确认即闭环 revised（与重放同一判定）
        let closed = match self.changes.note_revised(&self.requirements, organization, set_id, rev, actor, at) {
            Ok(closed) => closed,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("变更确认落盘后闭环判定失败（内部不一致）: {msg}"),
                }
            }
        };
        // 批准失效逐对象入审计（`approval-invalidated`）：已知受影响与影响未知的对象
        // 一律不得静默保留原批准
        let invalidated: &[InvalidatedApproval] = match &confirmed.state {
            ChangeState::Confirmed { invalidated, .. } => invalidated,
            _ => &[],
        };
        for item in invalidated {
            let (obj_target, obj_desc) = if item.kind == "draft" {
                (
                    format!("req-draft:{organization}@{set_id}:{}", confirmed.prev_rev),
                    format!("已签发草案 {} 的签发批准", item.id),
                )
            } else {
                (
                    format!("requirement:{organization}@{set_id}:{}", confirmed.prev_rev),
                    format!("冻结基线 {} 的冻结批准", item.id),
                )
            };
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ApproveDesignGate,
                target: obj_target,
                allowed: true,
                reason: format!(
                    "{AUDIT_LABEL_REQ_APPROVAL_INVALIDATED}: 变更确认 {target}（接受 {} 条变更条目）使上一版 {} 的{}显式失效（失效人 {actor}）；已知受影响与影响未知对象一律不得保留原批准，重新评审走新版本",
                    confirmed.changes.len(),
                    confirmed.prev_rev,
                    obj_desc
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        if let Some(revised) = &closed {
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::ApproveDesignGate,
                target: format!("req-change:{organization}@{set_id}:{rev}"),
                allowed: true,
                reason: format!(
                    "{AUDIT_LABEL_REQ_REVISED}: 变更 {organization}@{set_id}:{rev} 闭环 revised——重新评审后的新版本基线已冻结（重新签署生效），旧版 {} 留存且批准失效留痕",
                    revised.prev_rev
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        FactoryResponse::RequirementChange(closed.unwrap_or(confirmed))
    }

    /// 06.3 外部需求更新投递（9.06）：按（来源 ID × 修订号）去重——同键同摘要回放
    /// 原结果（`replayed` 审计，不重复导入、不重复触发变更分析）、同键异文冲突拒绝
    /// （`digest-conflict` 审计）；内部已导入修订的外部补投补记回执（不分析）；新修订
    /// 导入并自动触发变更分析（`change-analyzed` 审计）。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn requirement_external_update(
        &mut self,
        organization: &str,
        space_id: &str,
        set_id: &str,
        source_id: &str,
        rev: u64,
        source_anchor: &str,
        source_text: &str,
        items: &[ItemPlan],
        max_depth: u32,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        if self.spaces.get(space_id).is_none() {
            return FactoryResponse::Err { code: abi::ESRCH, message: format!("空间不存在: {space_id}") };
        }
        // 组织与空间所属组织一致（数据一致性不是权限问题，Admin 也不放过）
        if let Ok(Some(space_org)) = self.memberships.organization_of(&self.spaces, space_id) {
            if space_org != organization {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "外部需求更新 {organization}@{set_id}:{rev} 的组织与空间 {space_id} 所属组织 {space_org} 不一致"
                    ),
                };
            }
        }
        let depth = if max_depth == 0 { DEFAULT_IMPACT_MAX_DEPTH } else { max_depth as usize };
        let digest =
            import_digest(organization, space_id, set_id, rev, source_id, source_anchor, source_text, items);
        let target = format!("requirement:{organization}@{set_id}:{rev}");
        let at = now_ms();
        // 修订谱系绑定空间（F-1）：外部更新同样不得把新版本落到其他空间
        if let Some((conflict_rev, conflict_space)) =
            self.requirements.lineage_conflict(organization, set_id, space_id)
        {
            let msg = format!(
                "跨空间修订谱系拒绝: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 的谱系绑定空间 {conflict_space}（版本 {conflict_rev}），拒绝空间 {space_id} 的修订 {rev}"
            );
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::WorkflowCreate,
                target: target.clone(),
                allowed: false,
                reason: msg.clone(),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }
        match self
            .changes
            .admit_external(&self.requirements, organization, set_id, space_id, source_id, rev, &digest)
        {
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            Ok(ExternalAdmission::Conflict { saved_digest }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowCreate,
                    target,
                    allowed: false,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 同键异文，冲突拒绝（状态不变）: 已交付 {saved_digest} ≠ 本次 {digest}"
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 与已交付摘要冲突，拒绝（状态不变）"
                    ),
                }
            }
            Ok(ExternalAdmission::Replayed { record }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowCreate,
                    target,
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 同（来源, 修订）同摘要重复投递（首次交付 {}），回放原结果，不重复导入、不重复触发变更分析",
                        record.delivered_by
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::RequirementExternalUpdate(ExternalDelivery {
                    status: ExternalDeliveryStatus::Replayed,
                    record,
                    imported: None,
                    analysis: None,
                })
            }
            Ok(ExternalAdmission::InternalMatch) | Ok(ExternalAdmission::Fresh) => {
                // 内部已导入修订的补记与全新修订都走 WAL-first（补记要落外部回执）
                let op = FactoryWalOp::RequirementExternalUpdate {
                    organization: organization.into(),
                    space_id: space_id.into(),
                    set_id: set_id.into(),
                    source_id: source_id.into(),
                    rev,
                    source_anchor: source_anchor.into(),
                    source_text: source_text.into(),
                    items: items.to_vec(),
                    delivered_by: actor.into(),
                    at_ms: at,
                    max_depth: depth,
                };
                let mut snap = self.snapshot();
                if let Err(msg) = snap.apply(&op) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("外部需求更新未通过校验，未落盘: {msg}"),
                    };
                }
                if let Err(msg) = self.wal_append(snap, &op) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
                let delivery = match self.changes.deliver_external(
                    &mut self.requirements,
                    &self.plans,
                    organization,
                    space_id,
                    set_id,
                    source_id,
                    rev,
                    source_anchor,
                    source_text,
                    items,
                    actor,
                    at,
                    depth,
                ) {
                    Ok(delivery) => delivery,
                    Err(msg) => {
                        return FactoryResponse::Err {
                            code: abi::EINVAL,
                            message: format!("外部需求更新落盘后内存写入失败（内部不一致）: {msg}"),
                        }
                    }
                };
                let reason = if delivery.status == ExternalDeliveryStatus::Replayed {
                    format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 是内部已导入修订的外部补投（同源同文），补记回执，不重建、不重复分析"
                    )
                } else {
                    match &delivery.analysis {
                        Some(rec) => format!(
                            "{AUDIT_LABEL_REQ_CHANGE_ANALYZED}: 外部需求更新 {organization}@{set_id}:{source_id}:{rev} 新修订导入并自动触发变更分析（上一版 {} → {rev}）: {} 条变更条目，影响未知 {}，遗漏 {}",
                            rec.prev_rev,
                            rec.changes.len(),
                            if rec.impact.unknown.is_empty() {
                                "无".to_string()
                            } else {
                                rec.impact.unknown.join("、")
                            },
                            rec.impact.omissions.len(),
                        ),
                        None => format!(
                            "外部需求更新 {organization}@{set_id}:{source_id}:{rev} 新修订导入（该需求集首版，无上一版可对照，不触发变更分析）"
                        ),
                    }
                };
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowCreate,
                    target,
                    allowed: true,
                    reason,
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::RequirementExternalUpdate(delivery)
            }
        }
    }

    /// 06.3 按来源定位（9.06）：该来源交付的全部需求集/版本与历次变更状态；非 Admin
    /// 只看到可见空间内的条目（受影响的项目和版本从该查询面取得）。
    fn requirement_source_query(&mut self, source_id: &str, actor: &str, role: ActorRole) -> FactoryResponse {
        let entries = match self.changes.list_by_source(&self.requirements, source_id) {
            Ok(entries) => entries,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        let entries = match self.list_scope(actor, role) {
            Ok(None) => entries,
            Ok(Some(visible)) => entries.into_iter().filter(|e| visible.contains(&e.space_id)).collect(),
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        FactoryResponse::RequirementSource(entries)
    }

    // —— 09.1 质量证据中心：标准目录、冲突裁决、438C 受控导出与 5000B 证据化 ——

    /// 09.1 标准登记（登记态 = 草稿，不参与核查；受控走显式批准）。WAL-first：快照
    /// 副本重放同校验后落盘；校验失败只拒本次，落盘失败停机。
    #[allow(clippy::too_many_arguments)]
    fn standards_register(
        &mut self,
        standard_id: &str,
        category: StandardCategory,
        version: &str,
        organizations: Vec<String>,
        spaces: Vec<String>,
        object_types: Vec<String>,
        source: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let record = StandardRecord {
            standard_id: standard_id.to_string(),
            category,
            version: version.to_string(),
            status: Default::default(),
            scope: StandardScope { organizations, spaces, object_types },
            source: source.to_string(),
            registered_by: actor.to_string(),
            at_ms: now_ms(),
        };
        let target = format!("standard:{standard_id}@{version}");
        let op = FactoryWalOp::StandardsRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("标准登记未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        // WAL-first 后进内存；副本上已过同一套校验，防御性显式失败而不是吞掉
        if let Err(msg) = self.standards.register_standard(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("标准落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "标准登记（9.02）：登记人 {actor} 把 {standard_id}@{version}（类别 {}，来源 {source}）登记为草稿——受控须标准管理员显式批准，草稿不参与核查",
                category.as_label()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Standard(record)
    }

    /// 09.1 标准受控（9.02）：标准管理员（认证调用方）批准生效；受控标准才参与核查。
    /// WAL-first。
    fn standards_control(&mut self, standard_id: &str, version: &str, actor: &str, role: ActorRole) -> FactoryResponse {
        let target = format!("standard:{standard_id}@{version}");
        let at = now_ms();
        let op = FactoryWalOp::StandardsControl {
            standard_id: standard_id.into(),
            version: version.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("标准受控未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let controlled = match self.standards.control_standard(standard_id, version, actor, at) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("标准落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_STANDARD_CONTROLLED}: 标准管理员 {actor} 批准 {standard_id}@{version}（类别 {}）生效为受控——此后其条款参与核查与冲突检测",
                controlled.category.as_label()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Standard(controlled)
    }

    /// 09.1 条款登记：隶属（标准 × 版本），带主题标签（跨标准冲突检测键）与文本
    /// 锚点。WAL-first。
    fn standards_clause_register(&mut self, clause: Clause, actor: &str, role: ActorRole) -> FactoryResponse {
        let target = format!("clause:{}", clause.clause_id);
        let op = FactoryWalOp::StandardsClauseRegister(clause.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("条款登记未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.standards.register_clause(clause.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("条款落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "条款登记（9.02）：登记人 {actor} 把条款 {}（{}@{}，主题 {}，规则版本 {}，锚点 {}）挂入标准目录",
                clause.clause_id, clause.standard_id, clause.standard_version, clause.topic, clause.rule_version, clause.anchor
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Clause(clause)
    }

    /// 09.1 条款签署登记：技术核查的 proof（条款 × 制品摘要 × 截止时间，严格大于
    /// 语义——对齐 Task 1 `clause_check::supported`）。WAL-first。
    fn standards_clause_signoff(
        &mut self,
        clause_id: &str,
        digest: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("clause:{clause_id}#signoff");
        // 09.3 归档标签：同一（条款 × 摘要）已有先前签署记录（多为已过期被拒后重新审签）时
        // 归档为 `reviewed`（恢复路径）；旧签署记录留存可追溯，不覆盖历史。须在本次
        // 登记入内存前判定，否则新记录会把自己算作“先前签署”。
        let resigned = self
            .standards
            .signoffs
            .iter()
            .any(|s| s.clause_id == clause_id && s.digest == digest);
        let signoff = ClauseSignoff {
            clause_id: clause_id.into(),
            digest: digest.into(),
            valid_until_ms,
            signed_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::StandardsClauseSignoff(signoff.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("条款签署未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.standards.register_signoff(signoff.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("签署落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        let label_prefix = if resigned {
            format!("{AUDIT_LABEL_QUALITY_REVIEWED}: 重新审签恢复（09.3 归档）：")
        } else {
            String::new()
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed: true,
            reason: format!(
                "{label_prefix}条款签署（9.01/6.12）：签署人 {actor} 对条款 {clause_id} 就制品摘要 {digest} 签署，截止 {valid_until_ms}（严格大于语义，过期即失效）；旧签署记录留存可追溯"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::StandardsSignoff(signoff)
    }

    /// 09.1 冲突裁决（9.02）：冲突对（跨标准同主题且范围重叠）由认证调用方裁定；
    /// 裁决后冲突对不再阻塞；豁免带例外期限（过期不豁免）。WAL-first。
    fn standards_adjudicate(
        &mut self,
        left: &str,
        right: &str,
        outcome: Adjudication,
        basis: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let (target_left, target_right) = normalized_conflict_pair(left, right);
        let target = format!("standards-conflict:{target_left}|{target_right}");
        let at = now_ms();
        let op = FactoryWalOp::StandardsAdjudicate {
            left: left.into(),
            right: right.into(),
            outcome: outcome.clone(),
            adjudicator: actor.into(),
            basis: basis.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("冲突裁决未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let decided = match self.standards.adjudicate(left, right, outcome.clone(), actor, basis, at) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("裁决落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        let outcome_label = match &decided.outcome {
            Adjudication::Adopt { winner } => format!("采纳条款 {winner}"),
            Adjudication::Coexist { first, second } => format!("两者并存（优先序 {first} > {second}）"),
            Adjudication::Exempt { clause, valid_until_ms, .. } => {
                format!("豁免条款 {clause}（例外期限至 {valid_until_ms}）")
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target: target.clone(),
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_CONFLICT_ADJUDICATED}: 裁决人 {actor} 对冲突对 {left}/{right} 裁定：{outcome_label}；依据: {basis}；该对不再阻塞核查"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        // 豁免裁决另落一条豁免台账审计（含原因/批准人/例外期限——豁免依据可检索）
        if let Adjudication::Exempt { clause, reason, valid_until_ms } = &decided.outcome {
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::WorkflowAdvance,
                target: format!("clause:{clause}"),
                allowed: true,
                reason: format!(
                    "{AUDIT_LABEL_CLAUSE_EXEMPTED}: 条款 {clause} 获豁免（批准人 {actor}，例外期限 {valid_until_ms}，过期不豁免）：{reason}"
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        FactoryResponse::StandardsAdjudication(decided)
    }

    /// 09.1 438C 导出模板登记（未授权态；授权模板才可导出）。WAL-first。
    fn standards_template_register(&mut self, template_id: &str, version: &str, actor: &str, role: ActorRole) -> FactoryResponse {
        let template = ExportTemplate {
            template_id: template_id.into(),
            version: version.into(),
            authorized: None,
        };
        let target = format!("doc438c:{template_id}@{version}");
        let op = FactoryWalOp::StandardsTemplateRegister(template.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("导出模板登记未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.standards.register_template(template.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("模板落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "438C 导出模板登记（6.13）：登记人 {actor} 登记 {template_id}@{version}（未授权态——授权模板才可导出）"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::DocTemplate(template)
    }

    /// 09.1 438C 导出模板授权（授权人 = 认证调用方）。WAL-first。
    fn standards_template_authorize(&mut self, template_id: &str, version: &str, actor: &str, role: ActorRole) -> FactoryResponse {
        let target = format!("doc438c:{template_id}@{version}");
        let at = now_ms();
        let op = FactoryWalOp::StandardsTemplateAuthorize {
            template_id: template_id.into(),
            version: version.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("导出模板授权未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let authorized = match self.standards.authorize_template(template_id, version, actor, at) {
            Ok(template) => template,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("模板授权落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "438C 导出模板授权（6.13）：授权人 {actor} 批准 {template_id}@{version} 为受控模板——此后该模板可用于受控导出"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::DocTemplate(authorized)
    }

    /// 09.1 438C 受控导出（6.13）：授权模板下产出结构化导出物——模板版本、正文
    /// （`gjb438c_outline` 语义）、引用清单（回链 ID）与可审计缺项清单（输入缺失 +
    /// 适用条款缺签署逐项列出）。WAL-first：导出内容不随 op 携带，重放由输入确定性
    /// 重建（同源）；`at_ms` 兼作条款签署有效性的核查基准时刻。
    #[allow(clippy::too_many_arguments)]
    fn gjb438c_export_create(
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
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let op = FactoryWalOp::Gjb438cExportCreate {
            export_id: export_id.into(),
            template_id: template_id.into(),
            template_version: template_version.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            input: input.clone(),
            references: references.to_vec(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("438C 导出未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let export = match self.standards.create_export(
            export_id,
            template_id,
            template_version,
            organization,
            space_id,
            object_type,
            artifact_digest,
            input,
            references,
            actor,
            at,
        ) {
            Ok(export) => export,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("导出落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        let gap_detail = if export.missing.is_empty() {
            "无缺项".to_string()
        } else {
            format!(
                "缺项 {} 项: {}",
                export.missing.len(),
                export.missing.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>().join("、")
            )
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target: format!("export438c:{export_id}"),
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_GJB438C_EXPORTED}: 438C 受控导出 {export_id}（模板 {template_id}@{template_version}，生成人 {actor}，核查摘要 {artifact_digest}）：引用 {} 条；{gap_detail}（{READINESS_NOTE}）",
                export.references.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Export438c(export)
    }

    /// 09.1 5000B 证据记录登记（6.12）：真实工具记录（工具身份/构建 ID/制品摘要/
    /// 来源引用）；登记时已过期拒绝（`expired` 审计 + EINVAL）。WAL-first。准出布尔
    /// 只从登记记录推导——本接口家族不存在接受调用方布尔的入口（伪造布尔不能放行）。
    #[allow(clippy::too_many_arguments)]
    fn evidence_register(
        &mut self,
        organization: &str,
        space_id: &str,
        record_id: &str,
        kind: EvidenceKind,
        tool_identity: &str,
        build_id: &str,
        artifact_digest: &str,
        expires_at_ms: u64,
        source_ref: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let at = now_ms();
        let record = EvidenceRecord {
            record_id: record_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            kind,
            tool_identity: tool_identity.into(),
            build_id: build_id.into(),
            artifact_digest: artifact_digest.into(),
            at_ms: at,
            expires_at_ms,
            source_ref: source_ref.into(),
        };
        // 过期拒绝前置（expired）：登记即死证据不允许进台账冒充在档
        if expires_at_ms <= at {
            let reason = format!(
                "{AUDIT_LABEL_EVIDENCE_EXPIRED}: 证据 {record_id} 登记时已过期（截止 {expires_at_ms} ≤ 现在 {at}），拒绝登记——证据须在有效期内由真实工具登记"
            );
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::WorkflowCreate,
                target: format!("evidence:{record_id}"),
                allowed: false,
                reason: reason.clone(),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
            return FactoryResponse::Err { code: abi::EINVAL, message: reason };
        }
        let op = FactoryWalOp::EvidenceRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("证据登记未通过校验，未落盘: {msg}"),
            };
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.standards.register_evidence(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("证据落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target: format!("evidence:{record_id}"),
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_EVIDENCE_REGISTERED}: 证据 {record_id} 登记（类别 {}，工具身份 {tool_identity}，构建 {build_id}，制品摘要 {artifact_digest}，截止 {expires_at_ms}，来源 {source_ref}）",
                kind.as_label()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Evidence(record)
    }

    /// 09.1 5000B 证据包生成与查询 + 技术资料齐备性核查（6.12 P0）：六布尔由登记
    /// 证据推导（存在 + 未过期 + 制品摘要匹配——不接受调用方布尔）、适用条款过
    /// `clause_check::supported`、适用范围内未裁决冲突清零。输出与审计均注明：
    /// 技术资料齐备性核查，不授予合规认证。
    fn gjb5000b_package(
        &mut self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let now = now_ms();
        let report = self
            .standards
            .readiness(organization, space_id, object_type, artifact_digest, now);
        // 参与核查的证据记录（同组织/空间/摘要；过期记录一并返回供核对，不计入推导）
        let evidence: Vec<EvidenceRecord> = self
            .standards
            .evidence
            .values()
            .filter(|r| {
                r.organization == organization && r.space_id == space_id && r.artifact_digest == artifact_digest
            })
            .cloned()
            .collect();
        let expired = evidence.iter().filter(|r| r.expires_at_ms <= now).count();
        let derived = report.evidence;
        let evidence_ok = usize::from(derived.req_reviewed)
            + usize::from(derived.design_reviewed)
            + usize::from(derived.tests_passed)
            + usize::from(derived.secret_scan_clean)
            + usize::from(derived.sbom_generated)
            + usize::from(derived.rollback_verified);
        // 交叉核对：报告六布尔必须与同口径推导一致（报告器不引入第二套判定）
        debug_assert_eq!(derived, {
            let scoped: Vec<EvidenceRecord> = self
                .standards
                .evidence
                .values()
                .filter(|r| r.organization == organization && r.space_id == space_id)
                .cloned()
                .collect();
            derive_gjb5000b_evidence(&scoped, artifact_digest, now)
        });
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::MetricsRead,
            target: format!("readiness:{organization}:{space_id}:{object_type}"),
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_READINESS_CHECKED}: 技术资料齐备性核查（{READINESS_NOTE}）：六项证据 {evidence_ok}/6、适用条款 {} 条（缺有效签署 {} 条）、未决冲突 {} 对、过期证据 {expired} 条未计入；结论 passed={}",
                report.clauses.len(),
                report.missing_clause_proofs.len(),
                report.open_conflicts.len(),
                report.passed
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::EvidencePackage { report, evidence }
    }

    /// 09.2 拒绝落审计（`allowed: false`；审计失败沿用 if-let-Err 停机语义）。
    fn reject_with_audit(
        &mut self,
        actor: &str,
        role: ActorRole,
        action: Action,
        target: String,
        reason: String,
    ) -> FactoryResponse {
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target,
            allowed: false,
            reason: reason.clone(),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Err { code: abi::EINVAL, message: reason }
    }

    /// 09.2 带空间的 provenance 变体的组织↔空间一致性校验（数据一致性，不是权限
    /// 问题，Admin 也不放过；与 06.x 先例同口径）：请求组织必须等于空间所属组织，
    /// 否则改写组织标签即可把证据落到别的组织名下或绕过按组织记的签发者撤销。
    /// 拒绝落否认审计（`allowed: false`）后按原错误码返回；一致返回 `None`。
    fn provenance_scope_denial(
        &mut self,
        organization: &str,
        space_id: &str,
        action: Action,
        target: String,
        actor: &str,
        role: ActorRole,
    ) -> Option<FactoryResponse> {
        let (code, message) = if self.spaces.get(space_id).is_none() {
            (abi::ESRCH, format!("空间不存在: {space_id}"))
        } else {
            match self.memberships.organization_of(&self.spaces, space_id) {
                Err(e) => (abi::EINVAL, format!("成员关系表与空间目录漂移: {e}")),
                Ok(Some(space_org)) if space_org != organization => (
                    abi::EINVAL,
                    format!("请求组织 {organization} 与空间 {space_id} 所属组织 {space_org} 不一致"),
                ),
                Ok(_) => return None,
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target,
            allowed: false,
            reason: message.clone(),
        }) {
            return Some(FactoryResponse::Err { code: abi::EIO, message: e });
        }
        Some(FactoryResponse::Err { code, message })
    }

    /// 09.2 工具身份登记（2.08 P0）：工具身份是数据——替换供应商工具不改权限判定、
    /// 审计形态、错误码与制品格式（判定路径不对任何 vendor 特判）。WAL-first。
    fn provenance_tool_register(
        &mut self,
        vendor: &str,
        tool_id: &str,
        version: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let tool = ToolIdentity {
            vendor: vendor.into(),
            tool_id: tool_id.into(),
            version: version.into(),
        };
        let target = format!("provenance-tool:{}", tool.key());
        let op = FactoryWalOp::ProvenanceToolRegister(tool.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 工具身份登记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.provenance.register_tool(tool.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("工具身份落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 工具身份登记（2.08）：{actor} 登记 {}——工具身份是数据，替换供应商工具不改权限判定、审计形态、错误码与制品格式",
                tool.label()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ProvenanceTool(tool)
    }

    /// 09.2 签名策略登记（草稿态）：算法只接受固定枚举内的已知算法（未知算法显式
    /// 拒绝并落 `signature-rejected` 审计）；登记态必为草稿，受控走显式批准。WAL-first。
    fn provenance_policy_register(
        &mut self,
        policy_id: &str,
        version: &str,
        algorithm: &str,
        trust_roots: Vec<TrustRoot>,
        required_signers: Vec<String>,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("sigpolicy:{policy_id}@{version}");
        let algorithm = match SignatureAlgorithm::parse(algorithm) {
            Ok(algorithm) => algorithm,
            Err(msg) => {
                return self.reject_with_audit(
                    actor,
                    role,
                    Action::WorkflowCreate,
                    target,
                    format!(
                        "{AUDIT_LABEL_SIGNATURE_REJECTED}: 签名策略 {policy_id}@{version} 登记被拒——{msg}"
                    ),
                );
            }
        };
        let record = SignaturePolicyRecord {
            policy_id: policy_id.into(),
            version: version.into(),
            algorithm,
            trust_roots,
            required_signers,
            status: PolicyStatus::Draft,
            registered_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ProvenancePolicyRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 签名策略登记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.provenance.register_policy(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("签名策略落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 签名策略登记（9.02）：登记人 {actor} 把 {policy_id}@{version}（算法 {}，信任根 {} 个，必需签名者 {} 个）登记为草稿——受控才生效，须标准管理员/主管方显式批准",
                record.algorithm.as_label(),
                record.trust_roots.len(),
                record.required_signers.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::SignaturePolicy(record)
    }

    /// 09.2 签名策略受控（主管方确认生效；受控策略才参与验签）。WAL-first。
    fn provenance_policy_control(
        &mut self,
        policy_id: &str,
        version: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("sigpolicy:{policy_id}@{version}");
        let at = now_ms();
        let op = FactoryWalOp::ProvenancePolicyControl {
            policy_id: policy_id.into(),
            version: version.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!("{AUDIT_LABEL_SIGNATURE_REJECTED}: 签名策略受控被拒，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let controlled = match self.provenance.control_policy(policy_id, version, actor, at) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("签名策略落盘后内存写入失败（内部不一致）: {msg}"),
                };
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_SIGPOLICY_CONTROLLED}: 标准管理员/主管方 {actor} 批准签名策略 {policy_id}@{version}（算法 {}，信任根 {} 个，必需签名者 {} 个）生效为受控——受控策略才参与验签",
                controlled.algorithm.as_label(),
                controlled.trust_roots.len(),
                controlled.required_signers.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::SignaturePolicy(controlled)
    }

    /// 09.2 制品来源绑定登记（6.15）：七项齐全、工具身份须已登记；与同制品上一条
    /// 绑定的提交/依赖/环境/工具/签发者任一变化落变更记录并逐条入审计（4.03，可由
    /// 来源摘要复核）。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn provenance_binding_register(
        &mut self,
        organization: &str,
        space_id: &str,
        binding_id: &str,
        artifact_id: &str,
        artifact_digest: &str,
        source_commit: &str,
        dependencies: Vec<ProvenanceDependency>,
        build_env: BuildEnvironment,
        tool: ToolIdentity,
        signer: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("provenance:{binding_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let binding = ProvenanceBinding {
            binding_id: binding_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_id: artifact_id.into(),
            artifact_digest: artifact_digest.into(),
            source_commit: source_commit.into(),
            dependencies,
            build_env,
            tool,
            signer: signer.into(),
            registered_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ProvenanceBindingRegister(binding.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 制品来源绑定未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let changes = match self.provenance.register_binding(binding.clone()) {
            Ok(changes) => changes,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("制品来源绑定落盘后内存写入失败（内部不一致）: {msg}"),
                };
            }
        };
        // 4.03 变更可验审计：每次变更（提交/依赖/环境/工具/签发者任一变化）逐条入审计
        for change in &changes {
            let previous = if change.previous_digest.is_empty() {
                "（首次绑定）".to_string()
            } else {
                change.previous_digest.clone()
            };
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action: Action::WorkflowCreate,
                target: format!("provenance:{}", change.change_id),
                allowed: true,
                reason: format!(
                    "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 来源变更（4.03）：制品 {} 的 {} 变更 {} → {}（变更 {}，字段 {}）；可由来源摘要 {} 在 provenance 上复核",
                    change.artifact_id,
                    change.field.as_label(),
                    previous,
                    change.artifact_digest,
                    change.change_id,
                    change.field.as_label(),
                    change.artifact_digest
                ),
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: e };
            }
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 制品来源绑定登记（6.15）：{binding_id} 绑定制品 {artifact_id}（制品摘要 {artifact_digest}，源提交 {source_commit}，依赖 {} 项，构建环境 {}/{}/{}，工具身份 {}，签发者 {signer}，本次变更 {} 条）",
                binding.dependencies.len(),
                binding.build_env.toolchain,
                binding.build_env.target,
                binding.build_env.env_id,
                binding.tool.label(),
                changes.len()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ProvenanceBound { binding, changes }
    }

    /// 09.2 验签（ring Ed25519）：受控策略 + 策略内信任根 + 必需签发者 + 未撤销 +
    /// 数学验签全过才入档。未经验证的签名保持拒绝：任一不满足 → `signature-rejected`
    /// 审计（allowed=false）+ EINVAL，且不落 WAL、不入内存、不占验签 ID。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn provenance_signature_verify(
        &mut self,
        organization: &str,
        space_id: &str,
        verification_id: &str,
        artifact_digest: &str,
        policy_id: &str,
        policy_version: &str,
        submission: SignatureSubmission,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("signature:{verification_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowAdvance,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let at = now_ms();
        let op = FactoryWalOp::ProvenanceSignatureVerify {
            verification_id: verification_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            policy_id: policy_id.into(),
            policy_version: policy_version.into(),
            submission: submission.clone(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowAdvance,
                target,
                format!(
                    "{AUDIT_LABEL_SIGNATURE_REJECTED}: 验签 {verification_id} 被拒（未入档）——{msg}"
                ),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let record = match self.provenance.verify_signature(
            verification_id,
            organization,
            space_id,
            artifact_digest,
            policy_id,
            policy_version,
            &submission,
            actor,
            at,
        ) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("验签落盘后内存写入失败（内部不一致）: {msg}"),
                };
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_SIGNATURE_VERIFIED}: 验签通过（9.02）：{actor} 以受控策略 {}（算法 {}，信任根 {}）验证制品 {artifact_digest} 的签名——签发者 {}",
                record.policy,
                record.algorithm.as_label(),
                record.trust_root,
                record.signer
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::SignatureVerification(record)
    }

    /// 09.2 签发者撤销/恢复：撤销后其历史签名与证据不再有效（撤销态参与准出与验签
    /// 判定）；恢复保留撤销历史，旧验签不复活（归档 `reviewed` 恢复语义），须重新审签。
    /// WAL-first。
    fn provenance_signer_revocation(
        &mut self,
        organization: &str,
        signer: &str,
        reason: &str,
        action: SignerRevocationAction,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("signer:{organization}:{signer}");
        let record = SignerRevocationRecord {
            organization: organization.into(),
            signer: signer.into(),
            action,
            reason: reason.into(),
            by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ProvenanceSignerRevocation(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!(
                    "签发者{}被拒（未落盘）: {msg}",
                    match action {
                        SignerRevocationAction::Revoke => "撤销",
                        SignerRevocationAction::Reinstate => "恢复",
                    }
                ),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.provenance.record_signer_revocation(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("签发者撤销台账落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        let (label, text) = match action {
            SignerRevocationAction::Revoke => (
                AUDIT_LABEL_SIGNER_REVOKED,
                format!(
                    "签发者撤销（9.02）：{actor} 撤销组织 {organization} 的签发者 {signer}（原因 {reason}）——其历史签名与证据不再有效；恢复须显式操作并重新审签"
                ),
            ),
            SignerRevocationAction::Reinstate => (
                AUDIT_LABEL_PROVENANCE_REVIEWED,
                format!(
                    "签发者恢复（9.02）：{actor} 恢复组织 {organization} 的签发者 {signer}（依据 {reason}）——撤销历史保留，旧验签不复活，须重新审签"
                ),
            ),
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!("{label}: {text}"),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::SignerRevocation(record)
    }

    /// 09.2 离线规则库有效期设置：登记时已过期即拒（`expired` 审计，EINVAL）；
    /// 过期规则库查询面可见（expired 标志），且阻止要求新鲜证据的准出。WAL-first。
    fn provenance_rule_pack_set(
        &mut self,
        pack_id: &str,
        version: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("rulepack:{pack_id}@{version}");
        let at = now_ms();
        if valid_until_ms <= at {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!(
                    "{AUDIT_LABEL_PROVENANCE_EXPIRED}: 规则库 {pack_id}@{version} 登记时已过期（有效期至 {valid_until_ms} ≤ 登记 {at}），拒绝登记——过期规则库不得冒充在档"
                ),
            );
        }
        let pack = RulePack {
            pack_id: pack_id.into(),
            version: version.into(),
            valid_until_ms,
            registered_by: actor.into(),
            at_ms: at,
        };
        let op = FactoryWalOp::ProvenanceRulePackSet(pack.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 规则库登记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.provenance.set_rule_pack(pack.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("规则库落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 离线规则库登记（9.02）：{actor} 登记规则库 {pack_id}@{version}，有效期至 {valid_until_ms}——过期将显示并阻止要求新鲜证据的准出"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::RulePack(pack)
    }

    /// 09.2 离线规则库查询：沿 `list_scope`（成员关系表漂移显式失败）；过期标志可见。
    /// 规则库是工厂级对象（无空间归属），不按空间过滤。
    fn provenance_rule_pack_list(&self, actor: &str, role: ActorRole) -> FactoryResponse {
        match self.list_scope(actor, role) {
            Ok(_) => FactoryResponse::RulePacks(self.provenance.rule_pack_listing(now_ms())),
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
        }
    }

    /// 09.2 例外审批登记（带期限）：过期不豁免；只可豁免来源绑定类缺项（撤销状态与
    /// 签名验证不可豁免）；登记时已过期拒绝（`expired`）。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn provenance_exception_register(
        &mut self,
        organization: &str,
        space_id: &str,
        exception_id: &str,
        artifact_digest: &str,
        requirement: &str,
        reason: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("provenance-exception:{exception_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let at = now_ms();
        if valid_until_ms <= at {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!(
                    "{AUDIT_LABEL_PROVENANCE_EXPIRED}: 例外 {exception_id} 登记时已过期（截止 {valid_until_ms} ≤ 登记 {at}），过期例外不豁免，拒绝登记"
                ),
            );
        }
        let exception = ProvenanceException {
            exception_id: exception_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            requirement: requirement.into(),
            reason: reason.into(),
            approved_by: actor.into(),
            valid_until_ms,
            at_ms: at,
        };
        let op = FactoryWalOp::ProvenanceExceptionRegister(exception.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 例外审批未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.provenance.register_exception(exception.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("例外审批落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 例外审批（9.02）：{actor} 批准例外 {exception_id} 豁免制品 {artifact_digest} 的缺项 {requirement}（截止 {valid_until_ms}，理由 {reason}）——过期不豁免；撤销状态与签名验证不可豁免"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ProvenanceException(exception)
    }

    /// 09.2 制品来源准出核查（6.15「证据缺失不准出」）：规则库须存在且未过期（已过期
    /// → `expired` 审计 allowed=false + EINVAL，错误含规则库 ID 与有效期时间）；七项
    /// 绑定齐全、未撤销且签名已验证（经受控策略验签）；缺项逐项列出，任一未豁免缺项
    /// 阻断（passed=false）。恢复 `expired` 审计前不落任何状态（只读核查）。
    fn provenance_release_gate(
        &mut self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        rule_packs: &[String],
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let now = now_ms();
        let target = format!("release:{organization}:{space_id}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::MetricsRead,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let report = match self.provenance.release_gate(organization, space_id, artifact_digest, rule_packs, now) {
            Ok(report) => report,
            Err(msg) => {
                let reason = if msg.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED) {
                    msg
                } else {
                    format!("{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 准出核查被拒——{msg}")
                };
                return self.reject_with_audit(actor, role, Action::MetricsRead, target, reason);
            }
        };
        let unwaived = report.gaps.iter().filter(|g| g.waived_by.is_none()).count();
        let waived = report.gaps.len() - unwaived;
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::MetricsRead,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_PROVENANCE_EVIDENCE}: 制品来源准出核查（6.15）：{actor} 核查制品 {artifact_digest}（组织 {organization}，空间 {space_id}）——缺项 {unwaived} 项未豁免、{waived} 项经未过期例外豁免；签名已验证={}，签发者已撤销={}，规则库 {} 个未过期；结论 passed={}",
                report.signature_verified,
                report.signer_revoked,
                report.rule_packs.len(),
                report.passed
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ProvenanceReport(report)
    }

    // —— 09.3 晋升链路与重核、分级与跨域授权、未评定显示、测试门禁与制度钉版 ——

    /// 09.3 晋升/重核判定用的 QA（主体, 空间）对：从成员关系表派生当前在岗 QA，
    /// 不采信调用方请求（05.3 成员关系是唯一身份来源；`may_sign` 语义同 05）。
    fn promotion_qa(&self, space_id: &str) -> Vec<(String, String)> {
        self.memberships
            .active_memberships(space_id, now_secs())
            .iter()
            .filter(|record| record.post == QA_POST)
            .map(|record| (record.principal.clone(), space_id.to_string()))
            .collect()
    }

    /// 09.3 重核报告的归档标签：过期 → `expired`，未评定 → `unassessed`，通过 → `evidence`，
    /// 其余失败 → `recheck-failed`（标签优先级与 core `promote` 的拒绝前缀一致）。
    fn quality_recheck_label(report: &RecheckReport) -> &'static str {
        if report.expired {
            AUDIT_LABEL_QUALITY_EXPIRED
        } else if report.unassessed {
            AUDIT_LABEL_UNASSESSED
        } else if report.outcome == RecheckOutcome::Passed {
            AUDIT_LABEL_QUALITY_EVIDENCE
        } else {
            AUDIT_LABEL_RECHECK_FAILED
        }
    }

    /// 09.3 制品入库登记（1.14 开发库）：受控库/产品库只能经逐级晋升进入，不接受直接
    /// 登记。键已存在拒绝（不落盘）。WAL-first。
    fn promotion_stage_register(
        &mut self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        author: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("stage:{organization}:{space_id}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        // 作者基准取认证调用方：自报作者与调用方不一致一律拒绝（否则 QA 把自己写成
        // 别人再自签，独立签署形同自签）；省略（空串）即取调用方
        if !author.trim().is_empty() && author != actor {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!(
                    "{AUDIT_LABEL_PROMOTION_REJECTED}: 制品入库登记被拒：作者基准取认证调用方 {actor}，不接受自报作者 {author:?}——自报作者会让独立签署形同自签"
                ),
            );
        }
        let entry = StageEntry {
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            stage: LibraryStage::Dev,
            author: actor.into(),
            registered_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::PromotionStageRegister(entry.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 制品入库登记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_stage(entry.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("制品入库登记落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 制品入库登记（1.14）：{actor} 将制品 {artifact_digest} 登记入开发库（dev，组织 {organization}，空间 {space_id}，作者 {actor} = 入库登记人）——受控库/产品库只能经逐级晋升进入"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::StageEntry(entry)
    }

    /// 09.3 逐级晋升（1.14 + 09.3）：制品必须在当前阶段、同一摘要逐级晋升（越级/回退/
    /// 重复显式拒绝），五项重核 + 测评结论维度在**决策时刻**重算（不缓存），产品库发布
    /// 前须有达标评价（1.06：只看测试结果记录推导，不看进程退出码）。任一失效 → 拒绝并
    /// 列明失效项，审计 `expired`/`unassessed`/`promotion-rejected`/`test-gate-blocked`。
    /// 晋升记录追加保留（旧版可追溯）。WAL-first（判定输入随 op 落盘，重放同源）。
    #[allow(clippy::too_many_arguments)]
    fn promotion_create(
        &mut self,
        promotion_id: &str,
        organization: &str,
        space_id: &str,
        target_space_id: Option<&str>,
        artifact_digest: &str,
        to_stage: LibraryStage,
        object_type: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("promotion:{promotion_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::AssetPromote,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let target_space = target_space_id
            .filter(|s| !s.is_empty() && *s != space_id)
            .unwrap_or(space_id)
            .to_string();
        if target_space != space_id {
            if let Some(denied) = self.provenance_scope_denial(
                organization,
                &target_space,
                Action::AssetPromote,
                target.clone(),
                actor,
                role,
            ) {
                return denied;
            }
        }
        let request = PromotionRequest {
            promotion_id: promotion_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            target_space_id: target_space,
            artifact_digest: artifact_digest.into(),
            to_stage,
            object_type: object_type.into(),
            signer: actor.into(),
            qa: self.promotion_qa(space_id),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::PromotionCreate(request.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)
                || msg.starts_with(AUDIT_LABEL_UNASSESSED)
                || msg.starts_with(AUDIT_LABEL_RECHECK_FAILED)
                || msg.starts_with(AUDIT_LABEL_PROMOTION_REJECTED)
                || msg.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED)
            {
                msg
            } else {
                format!("{AUDIT_LABEL_PROMOTION_REJECTED}: 晋升 {promotion_id} 被拒: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::AssetPromote, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let (record, report) = match self.promotions.promote(&request, &self.standards, &self.provenance) {
            Ok(outcome) => outcome,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("晋升落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::AssetPromote,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 逐级晋升（1.14）：{actor} 将制品 {artifact_digest} 从 {} 库晋升到 {} 库（组织 {organization}，空间 {space_id} → {}，晋升 ID {promotion_id}，签署人 {actor}）；晋升时刻重核五项 + 测评结论：{}",
                record.from_stage.as_label(),
                record.to_stage.as_label(),
                record.target_space_id,
                report.summary()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Promotion { record, report }
    }

    /// 09.3 审批时刻重核（I-1）：05 工单门禁 / 07 模板审批节点若已绑定制品摘要
    /// （`ApprovalObjectBind`），审批决策前按同一 `recheck` 在决策时刻重算：批准人 =
    /// 认证调用方，作者 = 入库登记，QA = 空间在岗成员。非 Passed（expired / unassessed /
    /// approval-rejected）→ 拒绝审批（EPERM）并落否认审计，不依赖只读查询面；Passed →
    /// 落 `evidence` 审计并放行到既有审批路径（05/07 的成员与独立签署强制仍然执行）。
    /// 未绑定的审批对象沿用 05/07 既有语义（不重核）。绑定存在时对全部角色生效（含 Admin，
    /// fail-closed：不满足在岗 QA 独立签署即拒绝）。
    fn quality_approval_recheck(
        &mut self,
        actor: &str,
        role: ActorRole,
        action: Action,
        request: &FactoryRequest,
    ) -> Option<FactoryResponse> {
        let (kind, object_id, step_id, audit_target) = match request {
            FactoryRequest::WorkflowApproveGate { id } => {
                (ApprovalObjectKind::WorkflowGate, id.as_str(), None, format!("gate:{id}"))
            }
            FactoryRequest::TemplateNodeApprove { instance_id, step_id } => (
                ApprovalObjectKind::TemplateNode,
                instance_id.as_str(),
                Some(step_id.as_str()),
                format!("instance:{instance_id}#{step_id}"),
            ),
            _ => return None,
        };
        let binding = self
            .promotions
            .approval_binding(kind, object_id, step_id)
            .cloned()?;
        let Some(entry) = self
            .promotions
            .stage_of(&binding.organization, &binding.space_id, &binding.artifact_digest)
            .cloned()
        else {
            let msg = format!(
                "{AUDIT_LABEL_APPROVAL_REJECTED}: {actor} 审批被拒（审批时刻重核未通过）：制品 {} 在空间 {} 未登记入库——缺作者基准，无法比对签署独立性",
                binding.artifact_digest, binding.space_id
            );
            return Some(self.deny_audit(actor, role, action, audit_target, msg));
        };
        let ctx = RecheckContext {
            organization: binding.organization.clone(),
            space_id: binding.space_id.clone(),
            target_space_id: binding.space_id.clone(),
            object_type: binding.object_type.clone(),
            artifact_digest: binding.artifact_digest.clone(),
            author: entry.author.clone(),
            signer: actor.into(),
            qa: self.promotion_qa(&binding.space_id),
            now: now_ms(),
        };
        let report = self.promotions.recheck(&ctx, &self.standards, &self.provenance);
        if report.outcome != RecheckOutcome::Passed {
            // 标签顺序与 core 决策路径（promote/approve）一致：过期 → 整体未评定 → 拒绝
            let label = if report.expired {
                AUDIT_LABEL_QUALITY_EXPIRED
            } else if report.outcome == RecheckOutcome::Unassessed {
                AUDIT_LABEL_UNASSESSED
            } else {
                AUDIT_LABEL_APPROVAL_REJECTED
            };
            let msg = format!(
                "{label}: {actor} 审批被拒（审批时刻重核未通过，逐项：{}）——失效项：{}；明细：{}",
                report.summary(),
                report.failed_items().join("、"),
                report.failed_details().join("；")
            );
            return Some(self.deny_audit(actor, role, action, audit_target, msg));
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target: audit_target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 审批时刻重核通过（09.3）：{actor} 对{} {object_id} 的审批绑定制品 {}（组织 {}，空间 {}，作者 {}，批准人 {actor}）——审批决策前重算五项 + 测评结论：{}",
                kind.as_label(),
                binding.artifact_digest,
                binding.organization,
                binding.space_id,
                entry.author,
                report.summary()
            ),
        }) {
            return Some(FactoryResponse::Err { code: abi::EIO, message: e });
        }
        None
    }

    /// 审批类拒绝（EPERM）：落否认审计后返回（审批重核不通过等价于无权限放行）；审计写失败
    /// 时 EIO（与 reject_with_audit 同口径）。
    fn deny_audit(
        &mut self,
        actor: &str,
        role: ActorRole,
        action: Action,
        target: String,
        reason: String,
    ) -> FactoryResponse {
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action,
            target,
            allowed: false,
            reason: reason.clone(),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Err { code: abi::EPERM, message: reason }
    }

    /// 09.3 审批时刻重核（带摘要的审批条目）：审批时刻从入库登记取作者、认证调用方为批准人，
    /// 按同一 `recheck` 重算五项 + 测评结论（QA = 空间在岗成员）；非 Passed 拒绝审批并落
    /// 否认审计，不落审批记录；通过后审批记录落账（追加保留），供只读显示面按已记录签署人
    /// 判定签署独立性。WAL-first（判定输入随 op 落盘，重放同源）。
    #[allow(clippy::too_many_arguments)]
    fn quality_approve(
        &mut self,
        approval_id: &str,
        organization: &str,
        space_id: &str,
        target_space_id: Option<&str>,
        artifact_digest: &str,
        object_type: &str,
        subject: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("approval:{organization}:{space_id}:{approval_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let target_space = target_space_id
            .filter(|s| !s.is_empty() && *s != space_id)
            .unwrap_or(space_id)
            .to_string();
        if target_space != space_id {
            if let Some(denied) = self.provenance_scope_denial(
                organization,
                &target_space,
                Action::ApproveDesignGate,
                target.clone(),
                actor,
                role,
            ) {
                return denied;
            }
        }
        let request = ApprovalRequest {
            approval_id: approval_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            target_space_id: target_space,
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            subject: subject.into(),
            signer: actor.into(),
            qa: self.promotion_qa(space_id),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::QualityApprove(request.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)
                || msg.starts_with(AUDIT_LABEL_UNASSESSED)
                || msg.starts_with(AUDIT_LABEL_APPROVAL_REJECTED)
            {
                msg
            } else {
                format!("{AUDIT_LABEL_APPROVAL_REJECTED}: 审批 {approval_id} 被拒: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::ApproveDesignGate, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let (record, report) = match self.promotions.approve(&request, &self.standards, &self.provenance) {
            Ok(outcome) => outcome,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("审批落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 审批时刻重核通过（09.3）：{actor} 批准制品 {artifact_digest} 的审批条目 {approval_id}（组织 {organization}，空间 {space_id} → {}，对象类型 {object_type}，事项 {subject}）——批准人 {actor} 独立于作者 {}；审批时刻重算五项 + 测评结论：{}",
                request.target_space_id,
                record.author,
                report.summary()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Approval { record, report }
    }

    /// 09.3 审批对象→制品摘要绑定（05 工单门禁 / 07 模板审批节点）：对象必须真实存在且属于
    /// 声明空间；绑定存在时该对象的审批在决策时刻强制重核（非 Passed 拒绝审批）。键已存在
    /// 拒绝（不落盘）。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn approval_object_bind(
        &mut self,
        object_kind: ApprovalObjectKind,
        object_id: &str,
        step_id: Option<&str>,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let step = step_id.filter(|s| !s.is_empty());
        let target = format!(
            "approval-binding:{organization}:{space_id}:{}:{object_id}{}",
            object_kind.as_key(),
            match step {
                Some(step) => format!("#{step}"),
                None => String::new(),
            }
        );
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let object_space = match object_kind {
            ApprovalObjectKind::WorkflowGate => {
                if step.is_some() {
                    return self.reject_with_audit(
                        actor,
                        role,
                        Action::WorkflowCreate,
                        target,
                        format!(
                            "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：工单门禁按工单 ID 绑定，不得带步骤"
                        ),
                    );
                }
                match self.workflows.get(object_id) {
                    Some(w) => w.space_id.clone(),
                    None => {
                        return self.reject_with_audit(
                            actor,
                            role,
                            Action::WorkflowCreate,
                            target,
                            format!(
                                "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：{}不存在: {object_id}",
                                object_kind.as_label()
                            ),
                        )
                    }
                }
            }
            ApprovalObjectKind::TemplateNode => {
                let Some(inst) = self.template_instances.get(object_id) else {
                    return self.reject_with_audit(
                        actor,
                        role,
                        Action::WorkflowCreate,
                        target,
                        format!(
                            "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：{}不存在: {object_id}",
                            object_kind.as_label()
                        ),
                    );
                };
                let Some(step) = step else {
                    return self.reject_with_audit(
                        actor,
                        role,
                        Action::WorkflowCreate,
                        target,
                        format!(
                            "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：模板审批节点按（实例, 步骤）绑定，必须指明步骤 ID"
                        ),
                    );
                };
                if !inst.nodes.contains_key(step) {
                    return self.reject_with_audit(
                        actor,
                        role,
                        Action::WorkflowCreate,
                        target,
                        format!(
                            "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：模板实例 {object_id} 不存在步骤 {step}"
                        ),
                    );
                }
                inst.template.space_id.clone()
            }
        };
        if object_space != space_id {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!(
                    "{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定被拒：审批对象所属空间 {object_space} 与声明空间 {space_id} 不一致"
                ),
            );
        }
        let binding = ApprovalBinding {
            kind: object_kind,
            object_id: object_id.into(),
            step_id: step.map(str::to_string),
            organization: organization.into(),
            space_id: space_id.into(),
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            bound_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ApprovalObjectBind(binding.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_APPROVAL_REJECTED}: 审批对象绑定未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.bind_approval_object(binding.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("审批对象绑定落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 审批对象绑定（09.3）：{actor} 将{}{} {object_id} 绑定到制品 {artifact_digest}（组织 {organization}，空间 {space_id}，对象类型 {object_type}）——绑定存在时审批决策前强制按摘要重核（非 Passed 拒绝审批，未绑定沿用既有语义）",
                object_kind.as_label(),
                match step {
                    Some(step) => format!("（步骤 {step}）"),
                    None => String::new(),
                }
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ApprovalBinding(binding)
    }

    /// 09.3 晋升/审批重核查询（只读显示面）：五项（适用范围/分级/跨域授权/签署独立性/
    /// 例外期限）+ 测评结论在**查询时刻**重算（不缓存旧判定）；签署独立性按**已记录的
    /// 实际签署人**判定（不按读者身份），尚无签署记录时待签署人判定（签署时刻在晋升/
    /// 审批路径强制判定），作者取入库登记。只读查询，拒绝也落审计（缺入库登记不再有
    /// 作者基准 → 显式拒绝）。
    #[allow(clippy::too_many_arguments)]
    fn quality_recheck(
        &mut self,
        organization: &str,
        space_id: &str,
        target_space_id: Option<&str>,
        object_type: &str,
        artifact_digest: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("recheck:{organization}:{space_id}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::MetricsRead,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        // 查询走 list_scope：成员关系目录漂移显式失败（与目录读同口径）
        if let Err(msg) = self.list_scope(actor, role) {
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }
        let target_space = target_space_id
            .filter(|s| !s.is_empty() && *s != space_id)
            .unwrap_or(space_id)
            .to_string();
        let Some(entry) = self.promotions.stage_of(organization, space_id, artifact_digest).cloned() else {
            return self.reject_with_audit(
                actor,
                role,
                Action::MetricsRead,
                target,
                format!(
                    "{AUDIT_LABEL_RECHECK_FAILED}: 重核查询被拒：制品 {artifact_digest} 在空间 {space_id} 未登记入库——缺作者基准，无法比对签署独立性"
                ),
            );
        };
        let ctx = RecheckContext {
            organization: organization.into(),
            space_id: space_id.into(),
            target_space_id: target_space,
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            author: entry.author,
            signer: actor.into(),
            qa: self.promotion_qa(space_id),
            now: now_ms(),
        };
        // 只读显示面：签署独立性按已记录的实际签署人判定（不按读者身份）
        let report = self.promotions.recheck_display(&ctx, &self.standards, &self.provenance);
        let recorded = self
            .promotions
            .recorded_signer(organization, space_id, artifact_digest);
        let basis = match &recorded {
            Some((signer, source)) => {
                format!("签署独立性按已记录签署人 {signer}（来源 {source}）判定，不按读者身份")
            }
            None => "尚无审批/晋升签署记录，签署独立性待签署人判定（不按读者身份）".to_string(),
        };
        let label = Self::quality_recheck_label(&report);
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::MetricsRead,
            target,
            allowed: true,
            reason: format!(
                "{label}: 晋升/审批重核查询（09.3，查询时刻重算不缓存）：{actor} 读取制品 {artifact_digest} 的重核（组织 {organization}，空间 {space_id} → {}，对象类型 {object_type}）——结论 {}；{basis}；逐项：{}",
                ctx.target_space_id,
                report.outcome.as_label(),
                report.summary()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Recheck(report)
    }

    /// 09.3 未评定显示 + 审计导出（6.14 显示面）：缺制度版本或缺主管方测评结论时结论为
    /// 显式 `未评定`（既不是通过也不是失败）；导出面仍可用并带未评定/过期标志，附晋升
    /// 历史（旧版可追溯）与评价记录（核查回写）。查询走 list_scope：非 Admin 只导出其
    /// 可见空间内的晋升与评价条目。
    fn quality_status(
        &mut self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("quality-status:{organization}:{space_id}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::MetricsRead,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let visible = match self.list_scope(actor, role) {
            Ok(visible) => visible,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        let Some(entry) = self.promotions.stage_of(organization, space_id, artifact_digest).cloned() else {
            return self.reject_with_audit(
                actor,
                role,
                Action::MetricsRead,
                target,
                format!(
                    "{AUDIT_LABEL_RECHECK_FAILED}: 状态导出被拒：制品 {artifact_digest} 在空间 {space_id} 未登记入库——缺作者基准无法重算，导出不可用"
                ),
            );
        };
        let ctx = RecheckContext {
            organization: organization.into(),
            space_id: space_id.into(),
            target_space_id: space_id.into(),
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            author: entry.author,
            signer: actor.into(),
            qa: self.promotion_qa(space_id),
            now: now_ms(),
        };
        let mut export = self.promotions.status_export(&ctx, &self.standards, &self.provenance);
        if let Some(visible) = visible {
            export
                .promotions
                .retain(|p| visible.contains(&p.space_id) && visible.contains(&p.target_space_id));
            export.evaluations.retain(|e| visible.contains(&e.space_id));
        }
        let recorded = self
            .promotions
            .recorded_signer(organization, space_id, artifact_digest);
        let basis = match &recorded {
            Some((signer, source)) => {
                format!("签署独立性按已记录签署人 {signer}（来源 {source}）判定，不按读者身份")
            }
            None => "尚无审批/晋升签署记录，签署独立性待签署人判定（不按读者身份）".to_string(),
        };
        let label = if export.expired {
            AUDIT_LABEL_QUALITY_EXPIRED
        } else if export.unassessed {
            AUDIT_LABEL_UNASSESSED
        } else if export.outcome == RecheckOutcome::Passed {
            AUDIT_LABEL_QUALITY_EVIDENCE
        } else {
            AUDIT_LABEL_RECHECK_FAILED
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::MetricsRead,
            target,
            allowed: true,
            reason: format!(
                "{label}: 质量状态显示 + 审计导出（09.3）：{actor} 导出制品 {artifact_digest}（组织 {organization}，空间 {space_id}，对象类型 {object_type}）——结论 {}（未评定={}，过期={}）；{basis}；晋升历史 {} 条，评价 {} 条；导出保留：{}",
                export.outcome.as_label(),
                export.unassessed,
                export.expired,
                export.promotions.len(),
                export.evaluations.len(),
                export.note
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::QualityStatus(export)
    }

    /// 09.3 分级标记（6.14）：制品/证据密级标记，变更追加历史；与当前标记完全相同拒绝。
    /// WAL-first。
    fn classification_mark_set(
        &mut self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        level: ClassificationLevel,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("classification:{organization}:{space_id}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowAdvance,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let mark = ClassificationMark {
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            level,
            marked_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ClassificationMarkSet(mark.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowAdvance,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 分级标记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.set_classification(mark.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("分级标记落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 分级标记（6.14）：{actor} 将制品 {artifact_digest}（组织 {organization}，空间 {space_id}）标记为 {}（{}）；旧标记进历史保留",
                level.as_label(),
                if level.requires_cross_domain() {
                    "confidential/secret 级要求跨域授权在有效期内"
                } else {
                    "public/internal 级不强制跨域授权"
                }
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Classification(mark)
    }

    /// 09.3 跨域授权登记（带期限）：授权 ID 唯一；登记时已过期拒绝（`expired`）；过期不授权。
    /// WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn cross_domain_approve(
        &mut self,
        approval_id: &str,
        organization: &str,
        space_id: &str,
        from_space_id: Option<&str>,
        artifact_digest: &str,
        reason: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("cross-domain:{approval_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let from_space = from_space_id
            .filter(|s| !s.is_empty() && *s != space_id)
            .unwrap_or(space_id)
            .to_string();
        if from_space != space_id {
            if let Some(denied) = self.provenance_scope_denial(
                organization,
                &from_space,
                Action::ApproveDesignGate,
                target.clone(),
                actor,
                role,
            ) {
                return denied;
            }
        }
        let approval = CrossDomainApproval {
            approval_id: approval_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            from_space_id: from_space,
            artifact_digest: artifact_digest.into(),
            approved_by: actor.into(),
            reason: reason.into(),
            valid_until_ms,
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::CrossDomainApprovalRegister(approval.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED) {
                msg
            } else {
                format!("{AUDIT_LABEL_PROMOTION_REJECTED}: 跨域授权 {approval_id} 登记被拒: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::ApproveDesignGate, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_cross_domain_approval(approval.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("跨域授权落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 跨域授权登记（09.3）：{actor} 授权制品 {artifact_digest} 从空间 {} 到空间 {space_id} 的跨域发布（授权 {approval_id}，截止 {valid_until_ms}，理由 {reason}；过期不授权）",
                approval.from_space_id
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::CrossDomainApproval(approval)
    }

    /// 09.3 主管方测评结论登记（带期限）：结论为数据面（不做真实机构对接）；记录 ID 唯一；
    /// 登记时已过期拒绝（`expired`）；缺失或过期 → 重核/导出显示未评定。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn assessment_register(
        &mut self,
        assessment_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        authority: &str,
        conclusion: AssessmentConclusion,
        materials_ref: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("assessment:{assessment_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let record = AssessmentRecord {
            assessment_id: assessment_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            authority: authority.into(),
            conclusion,
            materials_ref: materials_ref.into(),
            valid_until_ms,
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::AssessmentRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED) {
                msg
            } else {
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 主管方测评结论 {assessment_id} 登记未通过校验，未落盘: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::ApproveDesignGate, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_assessment(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("测评结论落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 主管方测评结论登记（09.3）：{actor} 登记测评结论 {assessment_id}（制品 {artifact_digest}，组织 {organization}，空间 {space_id}，主管方 {authority}，结论 {}，材料 {materials_ref}，截止 {valid_until_ms}）——缺失或过期在重核显示未评定",
                conclusion.as_label()
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Assessment(record)
    }

    /// 09.3 测试结果记录登记（1.06）：测试项非空且 ID 唯一；进程退出码仅入档、不作达标
    /// 判据。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn test_result_register(
        &mut self,
        result_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        tool_identity: &str,
        build_id: &str,
        process_exit_code: i32,
        cases: Vec<TestCase>,
        source_ref: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("test-result:{result_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let record = TestResultRecord {
            result_id: result_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            tool_identity: tool_identity.into(),
            build_id: build_id.into(),
            process_exit_code,
            cases,
            source_ref: source_ref.into(),
            at_ms: now_ms(),
        };
        let (total, passed, failed, met) = (record.total(), record.passed(), record.failed(), record.met());
        let op = FactoryWalOp::TestResultRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 测试结果记录未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_test_result(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("测试结果记录落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 测试结果记录登记（1.06）：{actor} 登记测试结果 {result_id}（制品 {artifact_digest}，组织 {organization}，空间 {space_id}，工具 {tool_identity}，构建 {build_id}）——{total} 项中通过 {passed}、失败 {failed}，达标={met}（达标只从测试项推导；进程退出码 {process_exit_code} 仅入档不作判据；来源 {source_ref}）"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::TestResult(record)
    }

    /// 09.3 发布前质量门禁 + 评价回写（1.06 核心 P0）：达标只从最近一条测试结果记录推导
    /// （无记录视为未达标），进程退出码不作判据（退出码 0 但测试未达标 → 阻断发布）；核查
    /// 结果写回评价记录（条目/达标/证据引用）。未达标审计 `test-gate-blocked`，达标审计
    /// `evidence`。WAL-first（评价内容由已落地测试结果确定性重建，不随 op 携带）。
    fn release_quality_gate(
        &mut self,
        evaluation_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        subject: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("evaluation:{evaluation_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowAdvance,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let at = now_ms();
        let op = FactoryWalOp::ReleaseQualityGate {
            evaluation_id: evaluation_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            subject: subject.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED) {
                msg
            } else {
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 质量门禁核查未通过校验，未落盘: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::WorkflowAdvance, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let report = match self.promotions.release_quality_gate(
            evaluation_id,
            organization,
            space_id,
            artifact_digest,
            subject,
            actor,
            at,
        ) {
            Ok(report) => report,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("质量门禁核查落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        let (allowed, label) = if report.met {
            (true, AUDIT_LABEL_QUALITY_EVIDENCE)
        } else {
            (false, AUDIT_LABEL_TEST_GATE_BLOCKED)
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed,
            reason: format!(
                "{label}: 发布前质量门禁（1.06）：{actor} 核查评价 {evaluation_id}（制品 {artifact_digest}，组织 {organization}，空间 {space_id}，条目 {subject}）——达标={}（{}）；结果已回写评价 {}（达标={}，证据引用 {}）",
                report.met,
                report.reason,
                report.evaluation.evaluation_id,
                report.evaluation.met,
                report.evaluation.evidence_ref
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ReleaseGate(report)
    }

    /// 09.3 分保适用制度与范围确认（6.14 前置）：所列受控制度版本须存在、受控且适用范围
    /// 匹配（组织/空间/对象类型）；未确认不得进入后续核查。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn assurance_scope_confirm(
        &mut self,
        confirmation_id: &str,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        standards: Vec<String>,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("assurance-scope:{confirmation_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let confirmation = AssuranceScopeConfirmation {
            confirmation_id: confirmation_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            object_type: object_type.into(),
            artifact_digest: artifact_digest.into(),
            standards,
            confirmed_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::AssuranceScopeConfirm(confirmation.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!("{AUDIT_LABEL_ASSURANCE_REJECTED}: 分保适用制度和范围确认 {confirmation_id} 被拒，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.confirm_assurance_scope(confirmation.clone(), &self.standards) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("分保范围确认落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 分保适用制度和范围确认（6.14 前置）：{actor} 确认制品 {artifact_digest}（组织 {organization}，空间 {space_id}，对象类型 {object_type}）适用受控制度版本 {}——未确认不得进入后续核查",
                confirmation.standards.join("、")
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::AssuranceScope(confirmation)
    }

    /// 09.3 分保材料登记（6.14）：审计材料与测评材料引用；材料 ID 唯一。WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn assurance_materials_register(
        &mut self,
        materials_id: &str,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        audit_ref: &str,
        assessment_ref: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("assurance-materials:{materials_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let materials = AssuranceMaterials {
            materials_id: materials_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            artifact_digest: artifact_digest.into(),
            audit_ref: audit_ref.into(),
            assessment_ref: assessment_ref.into(),
            registered_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::AssuranceMaterialsRegister(materials.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 分保材料未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_assurance_materials(materials.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("分保材料落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 分保材料登记（6.14）：{actor} 登记制品 {artifact_digest}（组织 {organization}，空间 {space_id}）的审计材料 {audit_ref} 与测评材料 {assessment_ref}（材料 {materials_id}）"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::AssuranceMaterials(materials)
    }

    /// 09.3 分保/分级核查（6.14 核心 P0）：**先确认适用制度和范围**（未确认 → 拒绝进入
    /// 后续核查，审计 `assurance-rejected`）；确认后逐项验分级标记、跨域审批（有效期内）、
    /// 审计材料、测评材料（缺 → 未评定），逐项列出。只读核查，不落状态。
    fn assurance_check(
        &mut self,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("assurance:{organization}:{space_id}:{object_type}:{artifact_digest}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::MetricsRead,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        if let Err(msg) = self.list_scope(actor, role) {
            return FactoryResponse::Err { code: abi::EINVAL, message: msg };
        }
        let report = match self.promotions.assurance_check(
            organization,
            space_id,
            object_type,
            artifact_digest,
            &self.standards,
            now_ms(),
        ) {
            Ok(report) => report,
            Err(msg) => {
                let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED) {
                    msg
                } else {
                    format!("{AUDIT_LABEL_ASSURANCE_REJECTED}: 分保/分级核查被拒（未进入后续核查）: {msg}")
                };
                return self.reject_with_audit(actor, role, Action::MetricsRead, target, audit_reason);
            }
        };
        let label = match report.outcome {
            RecheckOutcome::Passed => AUDIT_LABEL_QUALITY_EVIDENCE,
            RecheckOutcome::Unassessed => AUDIT_LABEL_UNASSESSED,
            RecheckOutcome::Failed => AUDIT_LABEL_ASSURANCE_REJECTED,
        };
        let entries_summary = report
            .entries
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
            .join("、");
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::MetricsRead,
            target,
            allowed: report.outcome == RecheckOutcome::Passed,
            reason: format!(
                "{label}: 分保/分级核查（6.14）：{actor} 核查制品 {artifact_digest}（组织 {organization}，空间 {space_id}，对象类型 {object_type}，已确认适用制度 {}）——结论 {}（未评定={}）；逐项：{entries_summary}",
                report.confirmed_standards.join("、"),
                report.outcome.as_label(),
                report.unassessed
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::Assurance(report)
    }

    /// 09.3 制度版本登记（草稿态，9.03）：键已存在拒绝；受控走显式批准动作。WAL-first。
    fn policy_version_register(
        &mut self,
        policy_id: &str,
        version: &str,
        source: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("policy:{policy_id}@{version}");
        let record = PolicyVersionRecord {
            policy_id: policy_id.into(),
            version: version.into(),
            status: PolicyVersionStatus::Draft,
            source: source.into(),
            registered_by: actor.into(),
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::PolicyVersionRegister(record.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 制度版本登记未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_policy_version(record.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("制度版本落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 制度版本登记（9.03）：{actor} 登记制度 {policy_id}@{version}（草稿态，来源 {source}）——受控须显式批准；受控后新工单钉最新受控版本"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::PolicyVersion(record)
    }

    /// 09.3 制度版本受控（9.03）：草稿 → 受控；已受控拒绝重复批准。WAL-first。
    fn policy_version_control(
        &mut self,
        policy_id: &str,
        version: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("policy:{policy_id}@{version}");
        let at = now_ms();
        let op = FactoryWalOp::PolicyVersionControl {
            policy_id: policy_id.into(),
            version: version.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 制度版本受控未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let record = match self.promotions.control_policy_version(policy_id, version, actor, at) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("制度版本受控落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 制度版本受控（9.03）：{actor} 批准制度 {policy_id}@{version} 受控——新工单钉最新受控版本；旧工单沿用钉死原版，只能在授权下重放"
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::PolicyVersion(record)
    }

    /// 09.3 工单钉版（9.03）：创建时钉该制度**最新受控版本**；工单只钉一次；无受控版本
    /// 无法钉版（草稿不参与）。WAL-first（重放由已落地数据确定性重建）。
    fn work_order_pin(
        &mut self,
        work_order_id: &str,
        organization: &str,
        space_id: &str,
        policy_id: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("work-order-pin:{work_order_id}");
        if let Some(denied) = self.provenance_scope_denial(
            organization,
            space_id,
            Action::WorkflowCreate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let at = now_ms();
        let op = FactoryWalOp::WorkOrderPin {
            work_order_id: work_order_id.into(),
            organization: organization.into(),
            space_id: space_id.into(),
            policy_id: policy_id.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: 工单钉版未通过校验，未落盘: {msg}"),
            );
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let pin = match self.promotions.pin_work_order(work_order_id, organization, space_id, policy_id, actor, at) {
            Ok(pin) => pin,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("工单钉版落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowCreate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 工单钉版（9.03）：{actor} 为工单 {work_order_id}（组织 {organization}，空间 {space_id}）钉制度 {policy_id}@{}（创建时最新受控版本）——旧工单重放原版须经授权",
                pin.pinned_version
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::WorkOrderPin(pin)
    }

    /// 09.3 重放授权登记（9.03）：须指向该工单钉死的原版；登记时已过期拒绝（`expired`）。
    /// WAL-first。
    #[allow(clippy::too_many_arguments)]
    fn replay_authorization_register(
        &mut self,
        authorization_id: &str,
        work_order_id: &str,
        policy_id: &str,
        version: &str,
        valid_until_ms: u64,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("replay-auth:{authorization_id}");
        let Some(pin) = self.promotions.work_order_pins.get(work_order_id).cloned() else {
            return self.reject_with_audit(
                actor,
                role,
                Action::ApproveDesignGate,
                target,
                format!(
                    "{AUDIT_LABEL_REPLAY_DENIED}: 重放授权 {authorization_id} 被拒：工单 {work_order_id} 未钉版，无原版可重放"
                ),
            );
        };
        if let Some(denied) = self.provenance_scope_denial(
            &pin.organization,
            &pin.space_id,
            Action::ApproveDesignGate,
            target.clone(),
            actor,
            role,
        ) {
            return denied;
        }
        let authorization = ReplayAuthorization {
            authorization_id: authorization_id.into(),
            work_order_id: work_order_id.into(),
            policy_id: policy_id.into(),
            version: version.into(),
            authorized_by: actor.into(),
            valid_until_ms,
            at_ms: now_ms(),
        };
        let op = FactoryWalOp::ReplayAuthorizationRegister(authorization.clone());
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)
                || msg.starts_with(AUDIT_LABEL_REPLAY_DENIED)
            {
                msg
            } else {
                format!("{AUDIT_LABEL_REPLAY_DENIED}: 重放授权 {authorization_id} 登记被拒: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::ApproveDesignGate, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Err(msg) = self.promotions.register_replay_authorization(authorization.clone()) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("重放授权落盘后内存写入失败（内部不一致）: {msg}"),
            };
        }
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::ApproveDesignGate,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 重放授权登记（9.03）：{actor} 授权工单 {work_order_id}（空间 {}）在截止 {valid_until_ms} 前重放其钉死原版 {policy_id}@{version}——只能授权钉死的原版，过期不授权",
                pin.space_id
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::ReplayAuthorization(authorization)
    }

    /// 09.3 旧工单在授权下重放原版（9.03）：未授权/授权过期的重放被拒（`replay-denied`）；
    /// 重放执行的是工单钉死的版本（不随新版改变），当前最新受控版本并存可见。WAL-first。
    fn policy_replay(
        &mut self,
        replay_id: &str,
        work_order_id: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("policy-replay:{replay_id}");
        let at = now_ms();
        let op = FactoryWalOp::PolicyReplay {
            replay_id: replay_id.into(),
            work_order_id: work_order_id.into(),
            by: actor.into(),
            at_ms: at,
        };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            let audit_reason = if msg.starts_with(AUDIT_LABEL_REPLAY_DENIED)
                || msg.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)
            {
                msg
            } else {
                format!("{AUDIT_LABEL_REPLAY_DENIED}: 旧工单重放 {replay_id} 被拒: {msg}")
            };
            return self.reject_with_audit(actor, role, Action::WorkflowAdvance, target, audit_reason);
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let record = match self.promotions.replay_work_order(replay_id, work_order_id, actor, at) {
            Ok(record) => record,
            Err(msg) => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("旧工单重放落盘后内存写入失败（内部不一致）: {msg}"),
                }
            }
        };
        if let Err(e) = self.record_audit(GovernanceAudit {
            actor: actor.into(),
            actor_role: Some(role),
            action: Action::WorkflowAdvance,
            target,
            allowed: true,
            reason: format!(
                "{AUDIT_LABEL_QUALITY_EVIDENCE}: 旧工单授权重放（9.03）：{actor} 在授权（授权人 {}）下为工单 {work_order_id} 重放原版 {}@{}——当前最新受控版本 {} 并存可见",
                record.authorized_by,
                record.policy_id,
                record.version,
                record.latest_version.as_deref().unwrap_or("无")
            ),
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: e };
        }
        FactoryResponse::PolicyReplay(record)
    }

    /// 07.2 事件投递/重投（6.02 核心）：幂等键 = 组织 + 工单 + 步骤 + 尝试号，
    /// 按 `event_receipt::apply_once` 判定——
    /// - 新键：与业务结果（实例状态变更）一次 WAL 事务落盘（成功路径沿用 07.1
    ///   引擎审计，如 join），随后释放因它就绪的持留事件（按序补投）；
    /// - 同键同摘要：回放原结果（不重复创建业务成果），审计 `replayed`；
    /// - 同键异文：拒绝（审计 `digest-conflict`），状态不变；
    /// - 因果前驱未提交：订阅侧不投递（EAGAIN，事件进持留队列，前驱就绪后按序补投）。
    /// 摘要由本端从原始业务输入规范化计算；事件的组织/空间须与工单实例一致。
    fn workflow_event_deliver(
        &mut self,
        event_id: &str,
        causal_id: Option<&str>,
        organization: &str,
        space_id: &str,
        workflow_id: &str,
        step: &str,
        attempt: u32,
        payload: &str,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let event = match WorkflowEvent::new(
            organization,
            space_id,
            workflow_id,
            step,
            attempt,
            payload,
            event_id,
            causal_id,
        ) {
            Ok(event) => event,
            Err(msg) => return FactoryResponse::Err { code: abi::EINVAL, message: msg },
        };
        let Some(inst) = self.template_instances.get(workflow_id) else {
            return FactoryResponse::Err { code: abi::ESRCH, message: format!("模板实例不存在: {workflow_id}") };
        };
        if event.space_id != inst.template.space_id || event.organization != inst.template.organization {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!(
                    "事件 {} 的组织/空间（{}/{}）与工单 {} 的实例（{}/{}）不一致",
                    event.event_id,
                    event.organization,
                    event.space_id,
                    workflow_id,
                    inst.template.organization,
                    inst.template.space_id
                ),
            };
        }
        match self.events.admit(&event) {
            Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
            Ok(Admission::Conflict { saved_digest }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target: format!("event:{}", event.event_id),
                    allowed: false,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 事件 {} 与幂等键 {}:{}:{}:{} 的已提交摘要冲突（同号异文，冲突事件拒绝，状态不变）: 已提交 {saved_digest} ≠ 本次 {}",
                        event.event_id, event.organization, event.workflow_id, event.step, event.attempt, event.digest
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 事件 {} 与幂等键 {}:{}:{}:{} 的已提交摘要冲突，拒绝（状态不变）",
                        event.event_id, event.organization, event.workflow_id, event.step, event.attempt
                    ),
                }
            }
            Ok(Admission::Replay { original_event_id, seq }) => {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action: Action::WorkflowAdvance,
                    target: format!("event:{}", event.event_id),
                    allowed: true,
                    reason: format!(
                        "{AUDIT_LABEL_EVENT_REPLAYED}: 事件 {} 命中幂等键 {}:{}:{}:{} 的已提交摘要，回放原结果（原事件 {original_event_id}，序号 {seq}），不重复创建业务成果",
                        event.event_id, event.organization, event.workflow_id, event.step, event.attempt
                    ),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                let instance = self
                    .template_instances
                    .get(workflow_id)
                    .cloned()
                    .expect("回放的事件其工单实例必须仍在");
                FactoryResponse::EventDelivery {
                    status: EventDeliveryStatus::Replayed,
                    instance,
                    released: Vec::new(),
                }
            }
            Ok(Admission::WaitForPredecessor(missing)) => {
                // 同一事件的重复乱序投递不重复持留（前驱就绪后只补投一份）
                if !self.pending_events.holds(&event) {
                    self.pending_events.hold(event);
                }
                FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!(
                        "事件 {event_id} 的因果前驱 {missing} 未提交，订阅侧不投递（等待前驱，前驱就绪后按序补投）"
                    ),
                }
            }
            Ok(Admission::Fresh) => match self.commit_fresh_event(event, actor) {
                Err(resp) => resp,
                Ok(_) => {
                    let released = self.drain_held_events(actor, role);
                    let instance = self
                        .template_instances
                        .get(workflow_id)
                        .cloned()
                        .expect("事件应用后其实例必须在");
                    FactoryResponse::EventDelivery {
                        status: EventDeliveryStatus::Applied,
                        instance,
                        released,
                    }
                }
            },
        }
    }

    /// 新键事件的应用与同事务落盘（投递与补投共用）：引擎推进（完成回调语义）→
    /// WAL（快照副本重放同校验后 append）→ 内存（事件日志 + 实例）→ 引擎审计。
    /// 事件的尝试号必须与实例步骤的当前尝试号一致（幂等键与引擎尝试号对齐）。
    fn commit_fresh_event(&mut self, event: WorkflowEvent, actor: &str) -> Result<TemplateInstance, FactoryResponse> {
        let Some(mut inst) = self.template_instances.get(&event.workflow_id).cloned() else {
            return Err(FactoryResponse::Err {
                code: abi::ESRCH,
                message: format!("模板实例不存在: {}", event.workflow_id),
            });
        };
        match inst.nodes.get(&event.step).map(|ni| ni.attempt) {
            Some(attempt) if attempt != event.attempt => {
                return Err(FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!(
                        "事件 {} 的尝试号 {} 与实例 {} 步骤 {} 的当前尝试号 {attempt} 不一致",
                        event.event_id, event.attempt, event.workflow_id, event.step
                    ),
                });
            }
            Some(_) => {}
            None => {
                return Err(FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("实例 {} 没有步骤 {}", event.workflow_id, event.step),
                });
            }
        }
        // F-1：审批步骤的完成事件只有一个生产者——独立签署（may_sign）放行时刻派生
        // 的内部事件。外部事件不得完成审批门：否则外部摘要先占幂等键（组织+工单+
        // 步骤+尝试号），放行时派生的内部事件同键异文，approve 永久 digest-conflict。
        // 审批步骤的工作完成走 TemplateNodeComplete 进人工等待（那里不产事件）。
        // 只需拦 Running 态——其余状态沿用 complete_node 的既有拒绝面（人工等待/
        // 重复回调等照旧拒绝并留各自审计，消息被既有测试钉住）。
        if matches!(inst.nodes.get(&event.step).map(|ni| &ni.status), Some(TemplateNodeStatus::Running))
            && inst.template.node_def(&event.step).is_some_and(|def| def.requires_approval)
        {
            return Err(FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!(
                    "事件 {} 不能投递到人工审批步骤：实例 {} 步骤 {} 的完成事件只能由独立签署放行（TemplateNodeApprove）时派生，外部事件不得完成审批门（工作完成请走 TemplateNodeComplete 进人工等待）",
                    event.event_id, event.workflow_id, event.step
                ),
            });
        }
        let before = inst.audits.len();
        if let Err(msg) = inst.complete_node(&event.step, now_ms(), actor) {
            if let Err(e) = self.record_instance_audits(&inst.audits[before..]) {
                return Err(FactoryResponse::Err { code: abi::EIO, message: e });
            }
            return Err(FactoryResponse::Err { code: abi::EINVAL, message: msg });
        }
        if let Err((code, message)) = self.persist_workflow_event_op(FactoryWalOp::WorkflowEventCommit {
            instance: inst.clone(),
            event: event.clone(),
        }) {
            return Err(FactoryResponse::Err { code, message });
        }
        // WAL-first 后进内存；副本上已过同一套校验，这里防御性显式失败而不是吞掉
        if let Err(msg) = self.events.commit(event) {
            return Err(FactoryResponse::Err {
                code: abi::EINVAL,
                message: format!("事件落盘后内存提交失败（内部不一致）: {msg}"),
            });
        }
        self.template_instances.insert(inst.instance_id.clone(), inst.clone());
        if let Err(e) = self.record_instance_audits(&inst.audits[before..]) {
            return Err(FactoryResponse::Err { code: abi::EIO, message: e });
        }
        Ok(inst)
    }

    /// 07.2 前驱就绪后的按序补投：释放持留队列中前驱已提交的事件并逐一应用。
    /// 回放/冲突按归档标签审计后出队；应用失败（引擎拒绝等）的事件出队并保留其
    /// 引擎审计（重投由 `apply_once` 幂等兜底）。返回本次补投的事件 ID（按投递序）。
    fn drain_held_events(&mut self, actor: &str, role: ActorRole) -> Vec<String> {
        let mut released = Vec::new();
        loop {
            if self.is_halted() {
                break;
            }
            let ready = self.pending_events.release_ready(&self.events);
            if ready.is_empty() {
                break;
            }
            for event in ready {
                released.push(event.event_id.clone());
                match self.events.admit(&event) {
                    Ok(Admission::Fresh) => {
                        let _ = self.commit_fresh_event(event, actor);
                    }
                    Ok(Admission::Replay { original_event_id, seq }) => {
                        if let Err(_) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action: Action::WorkflowAdvance,
                            target: format!("event:{}", event.event_id),
                            allowed: true,
                            reason: format!(
                                "{AUDIT_LABEL_EVENT_REPLAYED}: 补投事件 {} 命中幂等键 {}:{}:{}:{} 的已提交摘要，回放原结果（原事件 {original_event_id}，序号 {seq}），不重复创建业务成果",
                                event.event_id, event.organization, event.workflow_id, event.step, event.attempt
                            ),
                        }) {
                            break;
                        }
                    }
                    Ok(Admission::Conflict { saved_digest }) => {
                        if let Err(_) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action: Action::WorkflowAdvance,
                            target: format!("event:{}", event.event_id),
                            allowed: false,
                            reason: format!(
                                "{AUDIT_LABEL_EVENT_DIGEST_CONFLICT}: 补投事件 {} 与幂等键 {}:{}:{}:{} 的已提交摘要冲突（同号异文，冲突事件拒绝）: 已提交 {saved_digest} ≠ 本次 {}",
                                event.event_id, event.organization, event.workflow_id, event.step, event.attempt, event.digest
                            ),
                        }) {
                            break;
                        }
                    }
                    // 级联释放依赖“同批释放的事件都会提交”的假设：若其前驱应用失败
                    // 未提交，这里按等待前驱重新持留（前驱由上游重投补齐）；
                    // 校验失败的事件出队丢弃（重投会得到同样的拒绝）
                    Ok(Admission::WaitForPredecessor(_)) => self.pending_events.hold(event),
                    Err(_) => {}
                }
            }
        }
        released
    }

    /// 07.2 内部事件的构造：实例步骤完成时确定性生成——事件 ID = 实例-步骤-尝试号
    /// （分隔符用 `-`：组件允许的字符集里只有 `.` 能拼出被 is_safe_id 禁止的 ".."，
    /// 尾点 ID 的实例不得因此无法推进），因果 ID = 同工单最近一条已提交事件，
    /// 摘要 = 规范化业务输入（排除传输重试时间）。
    /// 07.3（1.19 六助手审计还原）：业务输入追加执行角色标签与预算 token 数
    /// （`模板@版本:步骤:执行者:角色标签:预算`；无角色步骤记 none/0）——审计 +
    /// 事件日志即可还原每个角色的动作、输入/输出（摘要）、预算与交接（因果链），
    /// 不依赖内存态。
    fn build_internal_event(
        &self,
        inst: &TemplateInstance,
        step: &str,
        actor: &str,
    ) -> Result<WorkflowEvent, String> {
        let attempt = inst.nodes.get(step).map(|ni| ni.attempt).unwrap_or(0);
        let causal_id = self.events.last_event_id_of(&inst.instance_id);
        let (role_label, budget_tokens) = inst
            .template
            .node_def(step)
            .and_then(|def| def.role)
            .map(|role| (role.as_label().to_string(), profile_for(role).default_quota.tokens))
            .unwrap_or_else(|| ("none".to_string(), 0));
        WorkflowEvent::new(
            &inst.template.organization,
            &inst.template.space_id,
            &inst.instance_id,
            step,
            attempt,
            &format!(
                "{}@{}:{}:{}:{}:{}",
                inst.template.id, inst.template.version, step, actor, role_label, budget_tokens
            ),
            &internal_event_id(&inst.instance_id, step, attempt),
            causal_id.as_deref(),
        )
    }

    fn workflow_reject_gate(&mut self, id: &str, reason: String) -> FactoryResponse {
        let (aid, stage) = match self.workflows.get(id) {
            Some(w) => match w.status {
                WorkItemStatus::AwaitingApproval { aid, .. } | WorkItemStatus::Running { aid } => {
                    (aid, w.current_stage)
                }
                ref other => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("当前状态不可驳回: {other:?}"),
                    };
                }
            },
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        if let Err(msg) = self.runtime.kill_tree(aid) {
            return FactoryResponse::Err { code: abi::EINVAL, message: format!("级联终止失败: {msg}") };
        }
        if let Err(msg) = self.revoke_tools(aid) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        let status = WorkItemStatus::Rejected { reason: reason.clone() };
        let event = StageEvent {
            stage,
            action: "gate_rejected".into(),
            detail: format!("已 kill_tree(aid={aid}) 并吊销工具授权: {reason}"),
            ts_ms: now_ms(),
        };
        let item = self.workflows.get_mut(id).unwrap();
        item.status = status.clone();
        item.history.push(event.clone());
        let out = item.clone();
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status,
            event,
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        FactoryResponse::Workflow(out)
    }

    fn workflow_advance(&mut self, id: &str, artifact: Option<ArtifactRef>) -> FactoryResponse {
        let (prev_aid, cur_stage) = match self.workflows.get(id) {
            Some(w) => match w.status {
                WorkItemStatus::Running { aid } => (aid, w.current_stage),
                ref other => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("仅 Running 状态可推进阶段，当前 {other:?}"),
                    };
                }
            },
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        let outcome = match self.stage_outcome(id, prev_aid) {
            Ok(o) => o,
            Err(msg) => return FactoryResponse::Err { code: abi::EIO, message: msg },
        };
        let requires_approval = profile_for(primary_role_for_stage(cur_stage)).requires_approval;
        // 仅正常退出且直接推进时先预检，避免产线拒绝后重送产物重复登记。门禁仍在审批时预检。
        if !requires_approval && matches!(outcome, StageOutcome::Exited(ex) if exit_is_ok(&ex)) {
            if let Err(err) = self.preflight_next_stage(id) {
                return err;
            }
        }
        if let Some(art) = artifact {
            if let Err(msg) = self.workflows.record_artifact(id, cur_stage, art.clone()) {
                return FactoryResponse::Err { code: abi::EINVAL, message: msg };
            }
            if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordArtifact {
                id: id.to_string(),
                stage: cur_stage,
                artifact: art,
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: msg };
            }
        }
        match outcome {
            StageOutcome::Running => {
                return FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("阶段 Agent aid={prev_aid} 仍在运行，不能推进"),
                };
            }
            StageOutcome::Suspended => {
                return FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("阶段 Agent aid={prev_aid} 处于 DEEP 挂起，需审批恢复后才能推进"),
                };
            }
            StageOutcome::Unknown => {
                return FactoryResponse::Err {
                    code: abi::EAGAIN,
                    message: format!("无法确认阶段 Agent aid={prev_aid} 的退出状态（factoryd 停机期间退出或底座已回收），请重试或驳回"),
                };
            }
            StageOutcome::Exited(ex) => {
                if !exit_is_ok(&ex) {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!(
                            "阶段 Agent aid={} 异常退出（code={:?}, signal={:?}, reason={:?}），可重试或驳回",
                            ex.aid, ex.code, ex.signal, ex.reason
                        ),
                    };
                }
            }
        }
        if requires_approval {
            let gate_name = if cur_stage == Stage::OpsMaintain { "运维门禁" } else { "设计门禁" };
            let status = WorkItemStatus::AwaitingApproval {
                aid: prev_aid,
                gate_reason: format!("阶段 {cur_stage:?} 已完成，等待{gate_name}审批"),
            };
            let event = StageEvent {
                stage: cur_stage,
                action: "gate_reached".into(),
                detail: format!("阶段 Agent aid={prev_aid} 正常退出，进入{gate_name}待审"),
                ts_ms: now_ms(),
            };
            let item = self.workflows.get_mut(id).unwrap();
            item.status = status.clone();
            item.history.push(event.clone());
            let out = item.clone();
            if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                id: id.to_string(),
                stage: cur_stage,
                status,
                event,
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: msg };
            }
            return FactoryResponse::Workflow(out);
        }
        self.advance_to_next(id, prev_aid)
    }

    /// 阶段提示：标题、需求描述、产线、已登记产物，以及上下文 Agent 的日志尾部。
    /// 日志尾部是上一阶段 LLM 的输出，不可信，只截断（最后 40 行、最多 4000 字符），不净化。
    fn stage_prompt(&self, id: &str, stage: Stage, context: Option<(Aid, &str)>) -> String {
        let Some(w) = self.workflows.get(id) else {
            return format!("[{stage:?}] 工单 {id}");
        };
        let mut out = format!(
            "[{stage:?}] 工单 {id}: {}\n需求描述：{}\n产线：{}\n已登记产物：",
            w.title, w.description, w.line
        );
        if w.artifacts.is_empty() {
            out.push_str("\n- 无");
        } else {
            for (label, refs) in &w.artifacts {
                for r in refs {
                    out.push_str(&format!("\n- {label}: {}（{}）{}", r.name, r.kind, r.path));
                }
            }
        }
        if let Some((aid, label)) = context {
            if let Ok(text) = self.runtime.logs(aid, 40) {
                let tail: String = text
                    .chars()
                    .rev()
                    .take(4000)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !tail.trim().is_empty() {
                    out.push_str(&format!("\n{label}（aid={aid}）输出尾部：\n{tail}"));
                }
            }
        }
        out
    }

    fn workflow_retry_stage(&mut self, id: &str) -> FactoryResponse {
        let (old_aid, stage, space_id, workspace, line) = match self.workflows.get(id) {
            Some(w) => match w.status {
                WorkItemStatus::Running { aid } => (
                    aid,
                    w.current_stage,
                    w.space_id.clone(),
                    w.workspace.clone(),
                    w.line.clone(),
                ),
                ref other => {
                    return FactoryResponse::Err {
                        code: abi::EINVAL,
                        message: format!("仅 Running 工单可重试当前阶段，当前 {other:?}"),
                    };
                }
            },
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        let role = primary_role_for_stage(stage);
        if let Err(err) = self.dispatch_slots(&space_id, &mut profile_for(role), Some(&line)) {
            return err;
        }
        let outcome = match self.stage_outcome(id, old_aid) {
            Ok(o) => o,
            Err(msg) => return FactoryResponse::Err { code: abi::EIO, message: msg },
        };
        match outcome {
            StageOutcome::Running | StageOutcome::Suspended => {
                if let Err(msg) = self.runtime.kill_tree(old_aid) {
                    return FactoryResponse::Err {
                        code: abi::EAGAIN,
                        message: format!("无法终止旧阶段 Agent aid={old_aid}: {msg}"),
                    };
                }
            }
            StageOutcome::Exited(_) | StageOutcome::Unknown => {}
        }
        if let Err(msg) = self.revoke_tools(old_aid) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        if let Some(item) = self.workflows.get_mut(id) {
            item.last_exit = None;
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordExit { id: id.to_string(), exit: None }) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }

        let prompt = self.stage_prompt(id, stage, Some((old_aid, "上一次尝试")));
        let new_aid = match self.dispatch_task(&space_id, role, &workspace, &prompt, None, Some(line), true) {
            FactoryResponse::Dispatched { aid, .. } => aid,
            err => return err,
        };
        let status = WorkItemStatus::Running { aid: new_aid };
        let event = StageEvent {
            stage,
            action: "retry".into(),
            detail: format!("重试阶段 {stage:?}：旧 aid={old_aid}，新 aid={new_aid}"),
            ts_ms: now_ms(),
        };
        let item = self.workflows.get_mut(id).unwrap();
        item.status = status.clone();
        item.history.push(event.clone());
        let out = item.clone();
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status,
            event,
        }) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
        self.watch_stage_agent(id, new_aid);
        FactoryResponse::Workflow(out)
    }

    /// 吊销上一阶段的工具授权并进入下一阶段；运维态之后收口为 Completed。
    fn advance_to_next(&mut self, id: &str, prev_aid: Aid) -> FactoryResponse {
        let (cur_stage, space_id, workspace, line) = match self.workflows.get(id) {
            Some(w) => (
                w.current_stage,
                w.space_id.clone(),
                w.workspace.clone(),
                w.line.clone(),
            ),
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        if let Err(msg) = self.revoke_tools(prev_aid) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }

        match next_stage(cur_stage) {
            Some(next) => {
                let role = primary_role_for_stage(next);
                let prompt = self.stage_prompt(id, next, Some((prev_aid, "上一阶段 Agent")));
                let next_aid = match self.dispatch_task(
                    &space_id,
                    role,
                    &workspace,
                    &prompt,
                    None,
                    Some(line),
                    true,
                ) {
                    FactoryResponse::Dispatched { aid, .. } => aid,
                    err => return err,
                };
                let status = WorkItemStatus::Running { aid: next_aid };
                let event = StageEvent {
                    stage: next,
                    action: "advance".into(),
                    detail: format!("推进至 {:?}，启动 {:?} aid={next_aid}", next, role),
                    ts_ms: now_ms(),
                };
                let item = self.workflows.get_mut(id).unwrap();
                item.current_stage = next;
                item.status = status.clone();
                item.history.push(event.clone());
                let out = item.clone();
                if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                    id: id.to_string(),
                    stage: next,
                    status,
                    event,
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                self.watch_stage_agent(id, next_aid);
                FactoryResponse::Workflow(out)
            }
            None => {
                let status = WorkItemStatus::Completed;
                let event = StageEvent {
                    stage: cur_stage,
                    action: "complete".into(),
                    detail: "五态流水线全部验收完成".into(),
                    ts_ms: now_ms(),
                };
                let item = self.workflows.get_mut(id).unwrap();
                item.status = status.clone();
                item.completed_at_ms = Some(now_ms());
                item.history.push(event.clone());
                let out = item.clone();
                if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                    id: id.to_string(),
                    stage: cur_stage,
                    status,
                    event,
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Workflow(out)
            }
        }
    }

    pub fn audit_log_path(&self) -> &Path {
        self.audit_log.path()
    }
}

/// 门闩下的健康探测：等待名额有上限，超出立即返回 `EAGAIN`；拿到门闩后逐个探测。
/// 探测不碰服务状态，所以持门闩期间不会与服务锁形成环。
fn probe_health(gate: &Mutex<()>, waiters: &AtomicUsize, plugins: &[ToolPlugin]) -> FactoryResponse {
    if waiters.fetch_add(1, Ordering::SeqCst) >= MAX_HEALTH_WAITERS {
        waiters.fetch_sub(1, Ordering::SeqCst);
        return FactoryResponse::Err {
            code: abi::EAGAIN,
            message: format!("健康探测繁忙: 已有 {MAX_HEALTH_WAITERS} 个探测在等待"),
        };
    }
    let _gate = gate.lock().unwrap_or_else(|e| e.into_inner());
    waiters.fetch_sub(1, Ordering::SeqCst);
    FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())
}

/// 锁外补完第一阶段的结果：执行慢工作，再锁内记账。两个放锁入口共用这一段，
/// “执行时不持锁、只在做账时重新加锁”的顺序只写在这一处。
fn complete_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    deferred: Deferred<E>,
) -> FactoryResponse
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    match deferred {
        Deferred::Immediate(resp) => resp,
        Deferred::Tool(call) => {
            let outcome = call.run(); // 锁外
            svc.lock().unwrap().finish_tool(call, outcome) // 锁内记账
        }
        Deferred::Health(plugins) => {
            // 门闩与等待计数只在短持服务锁时克隆；探测期间既不持服务锁，也只占门闩。
            let (gate, waiters) = {
                let g = svc.lock().unwrap();
                (g.health_gate.clone(), g.health_waiters.clone())
            };
            probe_health(&gate, &waiters, &plugins)
        }
    }
}

/// UDS 放锁入口：锁内准备 → 锁外执行 → 锁内记账。
pub fn handle_uds_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    caller: UdsCaller,
    request: FactoryRequest,
) -> FactoryResponse
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    let deferred = svc.lock().unwrap().begin_uds(caller, request);
    complete_unlocked(svc, deferred)
}

/// HTTP 放锁入口：锁内准备 → 锁外执行 → 锁内记账。认证失败返回 `Err`。
pub fn handle_http_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    authorization: Option<&str>,
    request: FactoryRequest,
) -> Result<FactoryResponse, String>
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    let deferred = svc.lock().unwrap().begin_http(authorization, request)?;
    Ok(complete_unlocked(svc, deferred))
}

/// 保留最后 `cap` 条（由旧到新）。
fn keep_last<T>(v: &mut Vec<T>, cap: usize) {
    if v.len() > cap {
        v.drain(..v.len() - cap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{ActorDirectory, TokenStore};
    use factory_core::promotion::{AssuranceItem, RecheckItem, RecheckStatus};
    use factory_core::runtime::MockRuntimeClient;
    use factory_core::space::SpaceKind;
    use factory_core::standards::{ClauseCompliance, StandardStatus};
    use factory_toolbus::sha256::sha256_hex;
    use factory_toolbus::{MethodKind, ToolMethod, ToolPolicy, ToolRoot, ToolTransport};
    use std::os::unix::fs::PermissionsExt;

    struct MockExec;
    impl ToolExecutor for MockExec {
        fn execute(
            &self,
            plugin: &ToolPlugin,
            method: &str,
            _arguments: &serde_json::Value,
            _root: Option<&Path>,
        ) -> Result<serde_json::Value, factory_toolbus::proxy::ToolExecError> {
            Ok(serde_json::json!({ "plugin": plugin.id, "method": method }))
        }
    }

    fn stdio_plugin(id: &str, slot: &str, method: &str) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy::default(),
            methods: vec![ToolMethod {
                name: method.into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
        }
    }

    fn mk_svc(dir: &Path) -> FactoryService<MockRuntimeClient, MockExec> {
        FactoryService::with_executor(
            MockRuntimeClient::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("测试目录状态可加载")
    }

    type LineService = FactoryService<MockRuntimeClient, MockExec>;

    fn line_env(slots: &[&str]) -> (PathBuf, LineService, String) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("line-work-{}-{}-{seq}", std::process::id(), now_ms()));
        std::fs::create_dir(&dir).unwrap();
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces/r");
        std::fs::create_dir_all(&ws).unwrap();
        for (id, kind, parent) in [
            ("d", SpaceKind::Department, None),
            ("p", SpaceKind::Project, Some("d")),
            ("r", SpaceKind::Release, Some("p")),
        ] {
            svc.spaces.create(Space {
                kind,
                parent_id: parent.map(String::from),
                quota: Quota::unspecified(),
                allowed_slots: slots.iter().copied().map(String::from).collect(),
                ..sample_space(id)
            }).unwrap();
        }
        (dir, svc, ws.to_str().unwrap().into())
    }

    #[test]
    fn line_workflow_only() {
        let (dir, mut svc, ws) = line_env(&["comp.ai_dev"]);
        svc.tools.register(stdio_plugin("dev", "comp.ai_dev", "repo_search")).unwrap();
        for (wf, line, want) in [(false, "component", false), (true, "embedded", false),
                                 (true, "component", true)] {
            match svc.dispatch_task("r", RoleKind::AiCode, &ws, "probe", None, Some(line.into()), wf) {
                FactoryResponse::Dispatched { resolved_tools, .. } =>
                    assert_eq!(resolved_tools.iter().any(|s| s == "comp.ai_dev@dev"), want, "{line} wf={wf}"),
                other => panic!("dispatch failed: {other:?}"),
            }
        }
        let plugin = svc.tools.active_by_slot.remove("comp.ai_dev").unwrap();
        let before = svc.runtime.spawned.lock().unwrap().len();
        assert!(matches!(svc.dispatch_task("r", RoleKind::AiCode, &ws, "probe", None, Some("component".into()), true),
            FactoryResponse::Err { code: abi::ESRCH, .. }));
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), before);
        svc.tools.register(plugin).unwrap();
        svc.spaces.spaces.get_mut("d").unwrap().allowed_slots = vec!["scm.git".into()];
        assert!(matches!(svc.dispatch_task("r", RoleKind::AiCode, &ws, "probe", None, Some("component".into()), true),
            FactoryResponse::Err { code: abi::EPERM, .. }));
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn line_create(svc: &mut LineService, ws: &str, space: &str, line: &str) -> Aid {
        let req = FactoryRequest::WorkflowCreate {
            id: "w".into(), space_id: space.into(), title: "probe".into(), description: String::new(),
            workspace: ws.into(), line: Some(line.into()),
        };
        line_running(svc.handle_uds(UdsCaller::root(None), req), Stage::ProjectMgmt)
    }

    fn line_running(response: FactoryResponse, stage: Stage) -> Aid {
        match response {
            FactoryResponse::Workflow(WorkItem { current_stage, status: WorkItemStatus::Running { aid }, .. }) => {
                assert_eq!(current_stage, stage);
                aid
            }
            other => panic!("expected {stage:?} running: {other:?}"),
        }
    }

    fn line_advance(svc: &mut LineService, aid: Aid) -> FactoryResponse {
        svc.runtime.exit(aid, 0);
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowAdvance { id: "w".into(), artifact: None })
    }

    fn line_approve(svc: &mut LineService) -> FactoryResponse {
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowApproveGate { id: "w".into() })
    }

    // 通过注册表加载四个标准插件，让派发快照包含 App 身份。实际执行由 MockExec 接管。
    fn line_plugins(svc: &mut LineService, dir: &Path) {
        use factory_toolbus::lines::{component_line_plugins, embedded_line_plugins};
        use std::os::unix::fs::OpenOptionsExt;
        let bundle = dir.join("Line.app");
        std::fs::create_dir_all(bundle.join("Contents/Tools")).unwrap();
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o700)
            .open(bundle.join("Contents/mock")).unwrap();
        let mut manifest = rongos_app::manifest::AppManifest {
            id: "org.example.line".into(), name: "Line".into(), version: "1.0.0".into(),
            package_type: "RAPP".into(), architectures: vec![std::env::consts::ARCH.into()],
            main_executable: "Contents/mock".into(), capabilities: vec![], dependencies: vec![],
            conflicts: vec![], services: vec![], tools: vec![], agents: vec![], skills: vec![],
            rules: vec![], factory_lines: vec![], config_schema: None, health_check: None,
            default_quota: None, content_digest: None, signature: None,
        };
        for mut plugin in embedded_line_plugins().into_iter().chain(component_line_plugins()) {
            let ToolTransport::McpStdio { command, .. } = &mut plugin.transport else { panic!() };
            command.clone_from(&manifest.main_executable);
            let path = format!("Contents/Tools/{}.toml", plugin.id);
            std::fs::write(bundle.join(&path), toml::to_string(&plugin).unwrap()).unwrap();
            manifest.tools.push(path);
        }
        svc.tools.load_enabled_apps(&[factory_toolbus::apps::EnabledApp {
            id: manifest.id.clone(), version: manifest.version.clone(), architecture: std::env::consts::ARCH.into(),
            digest: String::new(), bundle_path: bundle, manifest,
        }]).unwrap();
        svc.tools.register(stdio_plugin("git", "scm.git", "status")).unwrap();
        svc.proc_dir = dir.join("proc");
        std::fs::create_dir(&svc.proc_dir).unwrap();
    }

    fn line_invoke(svc: &mut LineService, aid: Aid, slot: &str) -> FactoryResponse {
        let (method, arguments) = match slot {
            "emb.codegen" => ("arch_validate", serde_json::json!({"path":"input"})),
            "emb.sim" => ("emb_package_firmware", serde_json::json!({"binary_path":"input", "output_dir":"out"})),
            "comp.ai_dev" => ("repo_search", serde_json::json!({"pattern":"probe"})),
            "comp.observe" => ("health_probe", serde_json::json!({"url":"http://127.0.0.1:9110/healthz"})),
            _ => panic!("unexpected slot {slot}"),
        };
        std::fs::write(svc.proc_dir.join(aid.to_string()), format!("aid={aid}\nparent=0\npid=5555\n")).unwrap();
        svc.handle_uds(UdsCaller::root(Some(5555)), FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
            aid, slot: slot.into(), method: method.into(), arguments,
        }))
    }

    #[test]
    fn line_workflows_bind_only_their_stage_tools_through_both_gates() {
        for (line, design, code, ops, other_ops) in [
            ("embedded", Some(("emb.codegen", "emb-arch-validate")), None,
                ("emb.sim", "emb-firmware-packager"), "comp.observe"),
            ("component", None, Some(("comp.ai_dev", "comp-repo-dev")),
                ("comp.observe", "comp-runtime-observe"), "emb.sim"),
        ] {
            let (dir, mut svc, ws) = line_env(&["scm.git", "emb.codegen", "emb.sim", "comp.ai_dev", "comp.observe"]);
            line_plugins(&mut svc, &dir);
            std::fs::write(Path::new(&ws).join("input"), "probe").unwrap();
            std::fs::create_dir(Path::new(&ws).join("out")).unwrap();
            let mut response = {
                let aid = line_create(&mut svc, &ws, "r", line);
                assert!(svc.proxy.grants[&aid].slots.is_empty());
                line_advance(&mut svc, aid)
            };
            for (stage, extra) in [(Stage::ArchDesign, design), (Stage::DevBuild, code),
                                   (Stage::QualityVerify, None), (Stage::OpsMaintain, Some(ops))] {
                let aid = line_running(response, stage);
                let grant = &svc.proxy.grants[&aid];
                let mut expected = BTreeSet::new();
                if stage != Stage::OpsMaintain {
                    expected.insert("scm.git".to_string());
                    assert_eq!(grant.bound["scm.git"].id, "git");
                }
                if let Some((slot, id)) = extra {
                    expected.insert(slot.to_string());
                    assert_eq!(grant.bound[slot].id, id);
                    assert_eq!(grant.bound[slot].stage, stage);
                    assert_eq!(grant.bound_metadata[slot], AppPluginMetadata {
                        app_id: "org.example.line".into(), app_version: "1.0.0".into(), plugin_id: id.into(),
                    });
                }
                assert_eq!(grant.slots, expected, "{line} {stage:?}");
                assert_eq!(grant.bound.len(), expected.len());
                assert_eq!(grant.bound_metadata.len(), usize::from(extra.is_some()));
                if let Some((slot, id)) = extra {
                    let result = line_invoke(&mut svc, aid, slot);
                    assert!(matches!(&result, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output })
                        if output["plugin"] == id), "{result:?}");
                }
                if stage == Stage::OpsMaintain {
                    assert!(matches!(line_invoke(&mut svc, aid, other_ops),
                        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code: abi::EPERM, .. })));
                }
                response = line_advance(&mut svc, aid);
                if matches!(stage, Stage::ArchDesign | Stage::OpsMaintain) {
                    assert!(matches!(&response, FactoryResponse::Workflow(w)
                        if matches!(w.status, WorkItemStatus::AwaitingApproval { aid: a, .. } if a == aid)));
                    response = line_approve(&mut svc);
                }
                assert!(!svc.proxy.grants.contains_key(&aid));
            }
            assert!(matches!(response, FactoryResponse::Workflow(w) if w.status == WorkItemStatus::Completed));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn line_direct_dispatch_and_inherited_slots_do_not_opt_in() {
        for space in ["r", "p"] {
            let (dir, mut svc, ws) = line_env(&["emb.codegen", "scm.git"]);
            line_plugins(&mut svc, &dir);
            let direct = svc.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
                space_id: "r".into(), role: RoleKind::AiDesign, workspace: ws.clone(),
                prompt: "probe".into(), extra_quota: None, line: Some("embedded".into()),
            });
            let FactoryResponse::Dispatched { aid, resolved_tools, .. } = direct else { panic!("{direct:?}") };
            assert_eq!(resolved_tools, ["scm.git@git"]);
            assert_eq!(svc.runtime.spawned.lock().unwrap()[0].labels["rongos.line"], "embedded");
            assert!(matches!(line_invoke(&mut svc, aid, "emb.codegen"),
                FactoryResponse::ToolProxy(ToolProxyResponse::Err { code: abi::EPERM, .. })));
            svc.spaces.spaces.get_mut("r").unwrap().allowed_slots.clear();
            let first = line_create(&mut svc, &ws, space, "embedded");
            let design = line_running(line_advance(&mut svc, first), Stage::ArchDesign);
            assert_eq!(svc.proxy.grants[&design].slots, BTreeSet::from(["scm.git".into()]));
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn line_rejected_advance_records_artifact_only_on_resend() {
        let (dir, mut svc, ws) = line_env(&["emb.codegen", "scm.git"]);
        let first = line_create(&mut svc, &ws, "r", "embedded");
        svc.runtime.exit(first, 0);
        let art = ArtifactRef { name: "A".into(), path: "/w/a.md".into(), kind: "markdown".into() };
        let advance = |svc: &mut LineService| {
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowAdvance {
                id: "w".into(), artifact: Some(art.clone()),
            })
        };
        assert!(matches!(advance(&mut svc), FactoryResponse::Err { code: abi::ESRCH, .. }));
        assert!(svc.workflows.get("w").unwrap().artifacts.is_empty());
        assert!(svc.wal.load().unwrap().workflows.get("w").unwrap().artifacts.is_empty());

        line_plugins(&mut svc, &dir);
        line_running(advance(&mut svc), Stage::ArchDesign);
        let persisted = svc.wal.load().unwrap();
        for store in [&svc.workflows, &persisted.workflows] {
            assert_eq!(store.get("w").unwrap().artifacts["pm"].as_slice(), std::slice::from_ref(&art));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn line_wrong_stage_prevents_advance_before_revoke() {
        let (dir, mut svc, ws) = line_env(&["emb.codegen", "scm.git"]);
        let first = line_create(&mut svc, &ws, "r", "embedded");
        svc.tools.register(stdio_plugin("design", "emb.codegen", "arch_validate")).unwrap(); // DevBuild
        assert!(matches!(line_advance(&mut svc, first), FactoryResponse::Err { code: abi::ESRCH, .. }));
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 1);
        assert!(svc.proxy.grants.contains_key(&first));
        assert_eq!(svc.workflows.get("w").unwrap().status, WorkItemStatus::Running { aid: first });
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn line_failed_retry_preserves_running_agent_and_grant() {
        let (dir, mut svc, ws) = line_env(&["emb.codegen", "scm.git"]);
        let first = line_create(&mut svc, &ws, "r", "embedded");
        line_plugins(&mut svc, &dir);
        let design = line_running(line_advance(&mut svc, first), Stage::ArchDesign);
        svc.runtime.set_state(design, abi::AgentState::Running);
        let old = svc.workflows.get("w").unwrap().clone();
        let grant = svc.proxy.grants[&design].clone();
        let retry = |svc: &mut LineService| svc.handle_uds(UdsCaller::root(None),
            FactoryRequest::WorkflowRetryStage { id: "w".into() });
        let assert_preserved = |svc: &mut LineService, expected| {
            assert!(matches!(retry(svc), FactoryResponse::Err { code, .. } if code == expected));
            assert!(svc.runtime.killed_trees.lock().unwrap().is_empty());
            assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 2);
            assert_eq!(svc.workflows.get("w").unwrap(), &old);
            assert_eq!(svc.proxy.grants[&design], grant);
        };
        let mut plugin = grant.bound["emb.codegen"].clone();
        svc.tools.load_enabled_apps(&[]).unwrap();
        assert_preserved(&mut svc, abi::ESRCH);
        std::fs::write(Path::new(&ws).join("input"), "probe").unwrap();
        assert!(matches!(line_invoke(&mut svc, design, "emb.codegen"),
            FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })));
        svc.spaces.spaces.get_mut("p").unwrap().allowed_slots = vec!["scm.git".into()];
        assert_preserved(&mut svc, abi::EPERM);
        svc.spaces.spaces.get_mut("p").unwrap().allowed_slots.clear();
        svc.tools.register(ToolPlugin { stage: Stage::DevBuild, ..plugin.clone() }).unwrap();
        assert_preserved(&mut svc, abi::ESRCH);
        plugin.id = "replacement".into();
        svc.tools.register(plugin).unwrap();
        let new = line_running(retry(&mut svc), Stage::ArchDesign);
        assert_eq!(*svc.runtime.killed_trees.lock().unwrap(), vec![design]);
        assert!(!svc.proxy.grants.contains_key(&design));
        assert_eq!(svc.proxy.grants[&new].bound["emb.codegen"].id, "replacement");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn line_missing_code_plugin_keeps_design_awaiting_approval() {
        let (dir, mut svc, ws) = line_env(&["comp.ai_dev", "scm.git"]);
        svc.tools.register(stdio_plugin("git", "scm.git", "status")).unwrap();
        let first = line_create(&mut svc, &ws, "r", "component");
        let design = line_running(line_advance(&mut svc, first), Stage::ArchDesign);
        let FactoryResponse::Workflow(gated) = line_advance(&mut svc, design) else { panic!() };
        assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { .. }));
        let old = svc.proxy.grants[&design].clone();
        assert!(matches!(line_approve(&mut svc), FactoryResponse::Err { code: abi::ESRCH, .. }));
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 2);
        assert_eq!(svc.workflows.get("w").unwrap(), &gated);
        assert_eq!(svc.proxy.grants[&design], old);
        svc.tools.register(stdio_plugin("dev", "comp.ai_dev", "repo_search")).unwrap();
        let code = line_running(line_approve(&mut svc), Stage::DevBuild);
        assert_eq!(svc.proxy.grants[&code].bound["comp.ai_dev"].id, "dev");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn managed_kb_registration_and_legacy_reload() {
        // Isolate factoryd's process-wide settings from concurrent tests.
        let Some(dir) = std::env::var_os("TEST_FACTORY_KB_DIR") else {
            let dir = std::env::temp_dir().join(format!("factory-kb-{}", std::process::id()));
            for mode in ["1", "0"] {
                std::fs::create_dir(&dir).unwrap();
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", std::thread::current().name().unwrap()])
                    .env("TEST_FACTORY_KB_DIR", &dir)
                    .env("RONGOS_MANAGED_KB", mode)
                    .output().unwrap();
                std::fs::remove_dir_all(&dir).unwrap();
                assert!(output.status.success(), "RONGOS_MANAGED_KB={mode}: {output:?}");
            }
            return;
        };
        let dir = PathBuf::from(dir);
        let mode = std::env::var("RONGOS_MANAGED_KB").unwrap();
        std::fs::create_dir(dir.join("tools.d")).unwrap();
        let raw = include_str!("../../../deploy/tools.d/stage1-kb-docs.toml");
        std::fs::write(dir.join("tools.d/legacy.toml"), raw).unwrap();
        let mut svc = mk_svc(&dir);
        svc.app_registry_path = dir.join("registry.json");
        assert_eq!(svc.tools.get_slot("kb.docs").is_some(), mode != "1");
        let request = FactoryRequest::ToolRegister(stdio_plugin("local-kb", "kb.docs", "search"));
        let response = svc.handle_uds(UdsCaller::root(None), request);
        if mode == "1" {
            assert!(matches!(response, FactoryResponse::Err { code: abi::EPERM, ref message }
                if message == "kb.docs is managed"), "{response:?}");
            assert!(svc.tools.get_slot("kb.docs").is_none());
        } else {
            assert!(matches!(response, FactoryResponse::Ok));
            assert_eq!(svc.tools.get_slot("kb.docs").unwrap().id, "local-kb");
        }
        for id in ["first", "replacement"] {
            let req = FactoryRequest::ToolRegister(stdio_plugin(id, "scm.git", "status"));
            assert!(matches!(svc.handle_uds(UdsCaller::root(None), req), FactoryResponse::Ok));
            assert_eq!(svc.tools.get_slot("scm.git").unwrap().id, id);
        }
        // A missing directory is empty, but ELOOP must not discard a managed registry.
        svc.tools_dir = dir.join("loop");
        assert!(ToolRegistry::load_sources(&svc.tools_dir, mode == "1").unwrap().list().is_empty());
        std::os::unix::fs::symlink("loop", &svc.tools_dir).unwrap();
        let before = svc.tools.clone();
        for req in [FactoryRequest::ToolReload, FactoryRequest::AppReload] {
            let result = svc.handle_uds(UdsCaller::root(None), req);
            if mode == "1" {
                assert_eq!(svc.tools, before, "{result:?}");
                assert!(matches!(result, FactoryResponse::Err { code: abi::EINVAL, ref message }
                    if message.contains(&svc.tools_dir.display().to_string())), "{result:?}");
            } else {
                assert!(matches!(result, FactoryResponse::Ok | FactoryResponse::AppReload(_)));
                assert!(svc.tools.list().is_empty());
            }
        }
        svc.tools_dir = dir.join("tools.d");
        for req in [FactoryRequest::ToolReload, FactoryRequest::AppReload] {
            let result = svc.handle_uds(UdsCaller::root(None), req);
            assert!(matches!(result, FactoryResponse::Ok | FactoryResponse::AppReload(_)));
            let id = svc.tools.get_slot("kb.docs").map(|p| p.id.as_str());
            assert_eq!(id, (mode != "1").then_some("rongos-kb-docs"));
        }
    }

    #[test]
    fn app_reload_replaces_app_plugins_without_restarting_runtime() {
        let dir = std::env::temp_dir().join(format!("rongos-app-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tools.d")).unwrap();
        let static_plugin = stdio_plugin("static", "scm.git", "status");
        std::fs::write(
            dir.join("tools.d/static.toml"),
            toml::to_string(&static_plugin).unwrap(),
        )
        .unwrap();
        let mut svc = mk_svc(&dir);
        svc.app_registry_path = dir.join("var/lib/rongos/apps/registry.json");

        let report = svc.reload_enabled_apps().unwrap();

        assert!(report.loaded_apps.is_empty());
        assert_eq!(report.loaded_plugins, 0);
        assert_eq!(svc.tools.get_slot("scm.git").unwrap().id, "static");
        assert!(svc.runtime.list().is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// `mcp_http` + 不可达 URL：探测会真实发请求并失败，但宿主上不执行任何命令。
    fn http_plugin(id: &str, slot: &str, method: &str) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpHttp {
                url: "http://127.0.0.1:1/".into(),
                auth_token_file: None,
            },
            policy: ToolPolicy::default(),
            methods: vec![ToolMethod {
                name: method.into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
        }
    }

    /// 健康探测门闩：同一时刻只有一个探测在途，但门闩不是服务锁，控制面照常响应。
    #[test]
    fn health_probe_gate_serializes_probes_without_holding_the_service_lock() {
        let dir = std::env::temp_dir().join(format!("rongos-h2-health-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let svc = Arc::new(Mutex::new(mk_svc(&dir)));

        // 测试线程先占住门闩：之后进来的探测必须等，放行前一个都跑不完。
        let gate = svc.lock().unwrap().health_gate.clone();
        let held = gate.lock().unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let worker_svc = svc.clone();
        let plugins = vec![http_plugin("kb-docs", "kb.docs", "read")];
        let worker = std::thread::spawn(move || {
            let resp = complete_unlocked(&worker_svc, Deferred::Health(plugins));
            let _ = tx.send(resp);
        });

        assert!(
            matches!(
                rx.recv_timeout(std::time::Duration::from_millis(300)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "门闩被占时探测不得完成"
        );

        // 门闩不是服务锁：控制面请求照常在 1 秒内完成。
        let start = std::time::Instant::now();
        let resp = handle_uds_unlocked(&svc, UdsCaller::root(None), FactoryRequest::SpaceList);
        let elapsed = start.elapsed();
        assert!(matches!(resp, FactoryResponse::Spaces(_)), "控制面请求应正常返回: {resp:?}");
        assert!(elapsed < std::time::Duration::from_secs(1), "探测在途时控制面被阻塞了 {elapsed:?}");

        drop(held);
        let resp = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("放开门闩后探测必须完成");
        match resp {
            FactoryResponse::ToolHealth(reports) => assert_eq!(reports.len(), 1),
            other => panic!("预期 ToolHealth，得到 {other:?}"),
        }
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 等待门闩的探测有上限：第 5 个立即得到 EAGAIN，放开门闩后前 4 个依次完成。
    #[test]
    fn a_fifth_health_probe_waiting_for_the_gate_is_refused() {
        let dir = std::env::temp_dir().join(format!("rongos-h3-health-waiters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let svc = Arc::new(Mutex::new(mk_svc(&dir)));

        // 测试线程先占住门闩：之后进来的探测只能等。
        let (gate, waiters) = {
            let g = svc.lock().unwrap();
            (g.health_gate.clone(), g.health_waiters.clone())
        };
        let held = gate.lock().unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..MAX_HEALTH_WAITERS {
            let worker_svc = svc.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let plugins = vec![http_plugin("kb-docs", "kb.docs", "read")];
                let _ = tx.send(complete_unlocked(&worker_svc, Deferred::Health(plugins)));
            });
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiters.load(Ordering::SeqCst) < MAX_HEALTH_WAITERS {
            assert!(std::time::Instant::now() < deadline, "4 个探测应在 5 秒内开始等待");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // 第 5 个：立即 EAGAIN，不等门闩。放在线程里收，为的是没有上限时也不会卡死测试。
        let (tx5, rx5) = std::sync::mpsc::channel();
        let svc5 = svc.clone();
        let fifth = std::thread::spawn(move || {
            let plugins = vec![http_plugin("kb-docs", "kb.docs", "read")];
            let _ = tx5.send(complete_unlocked(&svc5, Deferred::Health(plugins)));
        });
        match rx5
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("第 5 个探测应立即被拒绝，而不是等门闩")
        {
            FactoryResponse::Err { code, .. } => assert_eq!(code, abi::EAGAIN),
            other => panic!("第 5 个探测应被拒绝，得到 {other:?}"),
        }
        assert_eq!(waiters.load(Ordering::SeqCst), MAX_HEALTH_WAITERS, "被拒绝的探测不得占等待名额");
        fifth.join().unwrap();

        drop(held);
        for _ in 0..MAX_HEALTH_WAITERS {
            match rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("放开门闩后探测必须完成")
            {
                FactoryResponse::ToolHealth(reports) => assert_eq!(reports.len(), 1),
                other => panic!("预期 ToolHealth，得到 {other:?}"),
            }
        }
        assert_eq!(waiters.load(Ordering::SeqCst), 0, "探测完成后等待名额应归零");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_mandatory_rbac_so_peercred_wal_crash_recovery_and_audit_log() {
        let dir = std::env::temp_dir().join(format!("rongos-p1-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let proc_dir = dir.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();
        std::fs::write(proc_dir.join("1"), "aid=1\nparent=0\npid=5555\n").unwrap();

        let mut svc = mk_svc(&dir);
        svc.proc_dir = proc_dir.clone();
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();

        // 1. 映射表里的 Developer 尝试创建空间 -> 强制 RBAC 拦截返回 EPERM 且落盘 audit.jsonl
        let denied = svc.handle_uds(
            UdsCaller { uid: 1001, gid: 1001, pid: None },
            FactoryRequest::SpaceCreate(Space {
                id: "dept-unauth".into(),
                name: "越权部门".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota::unspecified(),
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        );
        assert!(matches!(denied, FactoryResponse::Err { code, .. } if code == abi::EPERM));
        assert!(svc.spaces.get("dept-unauth").is_none());

        // 2. root（uid 0）创建空间 -> 自动建物理目录 0750 并写 WAL
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceCreate(Space {
                id: "dept-prod".into(),
                name: "生产部门".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, ..Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        );
        assert!(matches!(ok, FactoryResponse::Ok));
        assert!(dir.join("spaces").join("dept-prod").is_dir());

        // 2b. 未登记的 uid 自称什么都没用
        let unmapped = svc.handle_uds(
            UdsCaller { uid: 4242, gid: 4242, pid: None },
            FactoryRequest::SpaceCreate(Space {
                id: "dept-unmapped".into(),
                name: "未登记".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota::unspecified(),
                shared_assets: vec![],
                allowed_slots: vec![],
            }),
        );
        assert!(matches!(unmapped, FactoryResponse::Err { code, .. } if code == abi::EPERM));
        // 2c. Tool Proxy 没有对端 pid 时拒绝
        let no_pid = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
        );
        assert!(matches!(no_pid, FactoryResponse::Err { code, .. } if code == abi::EPERM));

        // 3. ToolProxy 对端 PID 防伪：pid=9999 冒充 aid=1 必须被 EPERM 拦截
        svc.proxy.grant(1, ["scm.git".to_string()], dir.join("ws"));
        let spoof = svc.handle_uds(
            UdsCaller { uid: 0, gid: 0, pid: Some(9999) },
            FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
        );
        assert!(matches!(spoof, FactoryResponse::Err { code, .. } if code == abi::EPERM));

        // 真实 pid=5555 匹配 /proc/fs/agents/1 -> 放行
        let legit = svc.handle_uds(
            UdsCaller { uid: 0, gid: 0, pid: Some(5555) },
            FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
        );
        assert!(matches!(legit, FactoryResponse::ToolProxy(ToolProxyResponse::Tools(_))));

        // ListTools 不写工具审计；Invoke 的拒绝写一条
        let tool_audit_count = |p: &Path| {
            std::fs::read_to_string(p)
                .unwrap_or_default()
                .lines()
                .filter(|l| l.contains("\"kind\":\"tool_proxy\""))
                .count()
        };
        let before = tool_audit_count(&dir.join("audit.jsonl"));
        let _ = svc.handle_uds(
            UdsCaller { uid: 0, gid: 0, pid: Some(5555) },
            FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
        );
        assert_eq!(tool_audit_count(&dir.join("audit.jsonl")), before, "ListTools 不得写工具审计");
        // 该测试没有注册 scm.git 的插件，Invoke 在“槽位无插件”一步被拒
        let denied_invoke = svc.handle_uds(
            UdsCaller { uid: 0, gid: 0, pid: Some(5555) },
            FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                aid: 1,
                slot: "scm.git".into(),
                method: "status".into(),
                arguments: serde_json::json!({}),
            }),
        );
        assert!(matches!(denied_invoke, FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) if code == abi::ESRCH));
        assert_eq!(tool_audit_count(&dir.join("audit.jsonl")), before + 1, "Invoke 的拒绝必须写一条工具审计");
        assert!(std::fs::read_to_string(dir.join("audit.jsonl"))
            .unwrap()
            .contains("\"deny_reason\":\"no_plugin\""));

        // 4. 审计日志已落盘（重启不丢）
        let audit_text = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit_text.contains("SO_PEERCRED 防伪拦截"));
        assert!(audit_text.contains("dept-unauth"));
        assert!(audit_text.contains("未登记的 uid=4242"));

        // 5. 模拟进程崩溃重启（不调 compact 直接 drop）-> 新实例经 WAL 完整恢复空间
        drop(svc);
        let recovered = mk_svc(&dir);
        assert!(recovered.spaces.get("dept-prod").is_some(), "重启后 WAL 必须恢复 dept-prod");
        assert!(recovered.spaces.get("dept-unauth").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn end_to_end_dispatch_applies_three_tier_quota_labels_mounts_and_tool_pruning() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces").join("rel-v0.4");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(dir.join("shared").join("standards")).unwrap();
        std::fs::create_dir_all(dir.join("shared").join("components")).unwrap();

        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "dept-core".into(),
                name: "核心研发部".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, cpu_ms: 2000, ..Quota::unspecified() },
                shared_assets: vec!["standards".into()],
                allowed_slots: vec!["kb.docs".into(), "scm.git".into(), "ci.build".into()],
            })),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "proj-rongos".into(),
                name: "RongOS 项目".into(),
                parent_id: Some("dept-core".into()),
                kind: SpaceKind::Project,
                quota: Quota { tokens: 50_000, ..Quota::unspecified() },
                shared_assets: vec!["components".into()],
                allowed_slots: vec!["kb.docs".into(), "scm.git".into()],
            })),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "rel-v0.4".into(),
                name: "v0.4 版本".into(),
                parent_id: Some("proj-rongos".into()),
                kind: SpaceKind::Release,
                quota: Quota { tokens: 80_000, ..Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));

        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolRegister(stdio_plugin("scm-git-mcp", "scm.git", "status"))),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolRegister(ToolPlugin {
                id: "kb-docs-bundle".into(),
                name: "知识库检索".into(),
                stage: Stage::ProjectMgmt,
                slot: "kb.docs".into(),
                version: "0.1.0".into(),
                transport: ToolTransport::RongosBundle {
                    bundle_path: "/var/lib/rongos/bundles/kb".into(),
                    default_args: vec![],
                },
                policy: ToolPolicy { read_only: true, ..ToolPolicy::default() },
                methods: vec![ToolMethod {
                    name: "kb_search".into(),
                    kind: MethodKind::Read,
                    path_args: vec![],
                    url_args: vec![],
                    url_allowlist: vec![],
                    args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
                }],
            })),
            FactoryResponse::Ok
        ));

        let resp = svc.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
            space_id: "rel-v0.4".into(),
            role: RoleKind::AiCode,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "实现模块 A".into(),
            extra_quota: None,
            line: Some("embedded".into()),
        });
        assert!(matches!(
            resp,
            FactoryResponse::Dispatched { aid: 1, effective_quota, .. } if effective_quota.tokens == 50_000
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_is_refused_while_a_declared_shared_asset_is_missing() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-c4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces").join("ws");
        std::fs::create_dir_all(&ws).unwrap();

        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "dept-m".into(),
                name: "挂载部门".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, ..Quota::unspecified() },
                shared_assets: vec!["standards".into()],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));

        let dispatch = || FactoryRequest::DispatchTask {
            space_id: "dept-m".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        };
        assert!(
            matches!(svc.handle_uds(UdsCaller::root(None), dispatch()), FactoryResponse::Err { code, .. } if code == abi::EINVAL),
            "共享资产目录不存在时必须拒绝派发"
        );
        std::fs::create_dir_all(dir.join("shared").join("standards")).unwrap();
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), dispatch()),
            FactoryResponse::Dispatched { aid: 1, .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a2_five_stage_workflow_deep_gate_tool_proxy_and_assets_e2e() {
        let (dir, mut svc, ws) = wf_env("a2-e2e");
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::ToolRegister(stdio_plugin("scm-git", "scm.git", "status")),
        );

        let aid1 = wf_create(&mut svc, "wf-101", "开发嵌入式心跳模块", "含 4A 评审与自动化测试", &ws, Some("embedded"));
        svc.runtime.exit(aid1, 0);
        let _ = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowAdvance { id: "wf-101".into(), artifact: None },
        );
        let aid2 = match svc.workflows.get("wf-101").unwrap().status {
            WorkItemStatus::Running { aid } => aid,
            ref other => panic!("预期 Running，得到 {other:?}"),
        };
        assert_eq!(aid2, 2);

        // 在途：DEEP 挂起 -> 待审
        svc.runtime.set_state(aid2, abi::AgentState::Running);
        let paused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowPauseForGate { id: "wf-101".into(), gate_reason: "等待 4A 评审".into() },
        );
        assert!(
            matches!(paused, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { .. })),
            "{paused:?}"
        );
        assert_eq!(*svc.runtime.suspended.lock().unwrap(), vec![(aid2, true)]);

        // 挂起生效后审批：只恢复，不推进、不派发新 Agent
        svc.runtime.set_state(aid2, abi::AgentState::Suspended { deep: true });
        let approved = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowApproveGate { id: "wf-101".into() },
        );
        assert!(
            matches!(approved, FactoryResponse::Workflow(ref item) if item.status == WorkItemStatus::Running { aid: aid2 }),
            "{approved:?}"
        );
        assert_eq!(*svc.runtime.resumed.lock().unwrap(), vec![aid2]);
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 2, "在途审批不得派发新 Agent");
        let history = &svc.workflows.get("wf-101").unwrap().history;
        assert!(
            history.iter().any(|e| e.detail.contains("审批人 root")),
            "审批人必须是认证身份: {history:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_stages_enter_awaiting_approval_and_only_the_right_role_advances() {
        let (dir, mut svc, ws) = wf_env("c3-gate");
        svc.actors = ActorDirectory::from_entries(vec![
            (1001, "dev-bob".into(), ActorRole::Developer),
            (1002, "arch-alice".into(), ActorRole::Architect),
        ])
        .unwrap();
        let advance = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            svc.handle_uds(
                UdsCaller::root(None),
                FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None },
            )
        };
        let approve = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, uid: u32| {
            svc.handle_uds(
                UdsCaller { uid, gid: uid, pid: None },
                FactoryRequest::WorkflowApproveGate { id: "wf-1".into() },
            )
        };
        let running_aid = |svc: &FactoryService<MockRuntimeClient, MockExec>| match svc.workflows.get("wf-1").unwrap().status {
            WorkItemStatus::Running { aid } => aid,
            ref other => panic!("预期 Running，得到 {other:?}"),
        };

        let aid1 = wf_create(&mut svc, "wf-1", "t", "d", &ws, None);
        svc.runtime.exit(aid1, 0);
        assert!(matches!(advance(&mut svc), FactoryResponse::Workflow(_)));
        let aid2 = running_aid(&svc);
        assert_eq!(svc.workflows.get("wf-1").unwrap().current_stage, Stage::ArchDesign);

        // 架构设计态正常退出 -> 出口门禁，不派发新 Agent
        svc.runtime.exit(aid2, 0);
        let gated = advance(&mut svc);
        assert!(
            matches!(gated, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2)),
            "{gated:?}"
        );
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 2, "门禁不得派发新 Agent");
        assert!(svc.workflows.get("wf-1").unwrap().history.iter().any(|e| e.action == "gate_reached"));

        // 待审时推进被拒
        let again = advance(&mut svc);
        assert!(matches!(again, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{again:?}");

        // Developer 越权审批 -> EPERM；Architect 审批 -> 推进到开发构建态
        let dev = approve(&mut svc, 1001);
        assert!(matches!(dev, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{dev:?}");
        match approve(&mut svc, 1002) {
            FactoryResponse::Workflow(item) => {
                assert_eq!(item.current_stage, Stage::DevBuild);
                assert_eq!(item.status, WorkItemStatus::Running { aid: 3 });
            }
            other => panic!("Architect 审批应推进，得到 {other:?}"),
        }

        // 开发构建态、质量验证态不是门禁，正常退出即推进
        for expected in [Stage::QualityVerify, Stage::OpsMaintain] {
            let aid = running_aid(&svc);
            svc.runtime.exit(aid, 0);
            match advance(&mut svc) {
                FactoryResponse::Workflow(item) => assert_eq!(item.current_stage, expected),
                other => panic!("预期推进到 {expected:?}，得到 {other:?}"),
            }
        }

        // 运维门禁：只有运维角色能放行
        let aid5 = running_aid(&svc);
        svc.runtime.exit(aid5, 0);
        assert!(matches!(advance(&mut svc), FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { .. })));
        assert!(matches!(approve(&mut svc, 1001), FactoryResponse::Err { code, .. } if code == abi::EPERM));
        assert!(matches!(approve(&mut svc, 1002), FactoryResponse::Err { code, .. } if code == abi::EPERM));
        let done = approve(&mut svc, 0);
        assert!(matches!(done, FactoryResponse::Workflow(ref item) if item.status == WorkItemStatus::Completed), "{done:?}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_needs_a_running_agent_and_approval_of_a_failed_stage_is_refused() {
        let (dir, mut svc, ws) = wf_env("c3-pause");
        let aid1 = wf_create(&mut svc, "wf-1", "t", "d", &ws, None);

        // 已退出的 Agent 不能在途挂起
        svc.runtime.exit(aid1, 0);
        let late = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowPauseForGate { id: "wf-1".into(), gate_reason: "x".into() },
        );
        assert!(matches!(late, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{late:?}");
        assert!(svc.runtime.suspended.lock().unwrap().is_empty());

        // 在途挂起后 Agent 异常退出 -> 审批被拒，只能驳回
        let _ = svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None });
        let aid2 = match svc.workflows.get("wf-1").unwrap().status {
            WorkItemStatus::Running { aid } => aid,
            ref other => panic!("预期 Running，得到 {other:?}"),
        };
        svc.runtime.set_state(aid2, abi::AgentState::Running);
        let _ = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowPauseForGate { id: "wf-1".into(), gate_reason: "等待评审".into() },
        );
        svc.runtime.exit(aid2, 9);
        let refused = svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowApproveGate { id: "wf-1".into() });
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{refused:?}");
        assert!(svc.runtime.resumed.lock().unwrap().is_empty());
        assert!(matches!(
            svc.workflows.get("wf-1").unwrap().status,
            WorkItemStatus::AwaitingApproval { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a3_and_a4_pricing_tickets_lines_and_efficiency_e2e() {
        let dir = std::env::temp_dir().join(format!("rongos-a34-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fake_ledger = dir.join("ledger.json");
        std::fs::write(&fake_ledger, r#"{"accounts":{},"space_tokens":{"dept-ops":12345}}"#).unwrap();

        let mut svc = mk_svc(&dir);
        svc.gateway_ledger_path = fake_ledger;
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "dept-ops".into(),
            name: "运维部".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 100_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }));

        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::LineLoadPack { kind: LineKind::Embedded }),
            FactoryResponse::LineLoaded { loaded_plugins: 2, .. }
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::TicketOpen {
                id: "t-1".into(),
                space_id: "dept-ops".into(),
                reporter: "user-z".into(),
                reporter_party: TicketParty::EndUser,
                title: "断网重连".into(),
                detail: "ARM64".into(),
            }),
            FactoryResponse::Ticket(_)
        ));
        match svc.handle_uds(UdsCaller::root(None), FactoryRequest::EfficiencyReport) {
            FactoryResponse::Efficiency(snap) => {
                assert_eq!(snap.tokens_by_space.get("dept-ops").copied(), Some(12345));
            }
            other => panic!("预期 Efficiency，得到 {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dispatch_rejects_workspace_outside_root_missing_or_symlinked() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws_root = dir.join("workspaces");
        std::fs::create_dir_all(ws_root.join("ok")).unwrap();
        std::os::unix::fs::symlink("/etc", ws_root.join("escape")).unwrap();

        let mut svc = mk_svc(&dir);
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "dept-ws".into(),
                name: "工作区校验部".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: Quota { tokens: 100_000, ..Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));

        let dispatch = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, ws: &str| {
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
                space_id: "dept-ws".into(),
                role: RoleKind::AiCode,
                workspace: ws.into(),
                prompt: "x".into(),
                extra_quota: None,
                line: None,
            })
        };
        let is_einval = |r: FactoryResponse| matches!(r, FactoryResponse::Err { code, .. } if code == abi::EINVAL);

        assert!(is_einval(dispatch(&mut svc, "/etc")));
        assert!(is_einval(dispatch(&mut svc, ws_root.join("missing").to_str().unwrap())));
        assert!(is_einval(dispatch(&mut svc, ws_root.join("escape").to_str().unwrap())));
        assert!(is_einval(dispatch(&mut svc, ws_root.to_str().unwrap())));
        assert!(svc.runtime.spawned.lock().unwrap().is_empty(), "被拒的派发不得拉起 Agent");

        let ok_ws = ws_root.join("ok");
        assert!(matches!(dispatch(&mut svc, ok_ws.to_str().unwrap()), FactoryResponse::Dispatched { aid: 1, .. }));
        let canon = ok_ws.canonicalize().unwrap();
        assert_eq!(svc.proxy.grants.get(&1).unwrap().workspace, canon);
        let spawned = svc.runtime.spawned.lock().unwrap();
        assert!(spawned[0].args.contains(&canon.to_string_lossy().into_owned()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_space(id: &str) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 100_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    /// 建一个带工作区的临时环境：返回 (目录, 服务, 工作区路径)
    fn wf_env(name: &str) -> (PathBuf, FactoryService<MockRuntimeClient, MockExec>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rongos-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = mk_svc(&dir);
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-1"))),
            FactoryResponse::Ok
        ));
        (dir, svc, ws)
    }

    fn wf_create(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        id: &str,
        title: &str,
        description: &str,
        ws: &Path,
        line: Option<&str>,
    ) -> Aid {
        let resp = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowCreate {
                id: id.into(),
                space_id: "dept-1".into(),
                title: title.into(),
                description: description.into(),
                workspace: ws.to_string_lossy().into_owned(),
                line: line.map(str::to_string),
            },
        );
        match resp {
            FactoryResponse::Workflow(item) => match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running，得到 {other:?}"),
            },
            other => panic!("WorkflowCreate 失败: {other:?}"),
        }
    }

    fn advance_wf2(svc: &mut FactoryService<MockRuntimeClient, MockExec>) -> FactoryResponse {
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowAdvance {
                id: "wf-2".into(),
                artifact: Some(ArtifactRef { name: "需求规格".into(), path: "/w/spec.md".into(), kind: "markdown".into() }),
            },
        )
    }

    #[test]
    fn legacy_snapshot_and_wal_grants_advance_under_bundle_workspace() {
        let (dir, mut svc, ws) = wf_env("bundle-workflow");
        let legacy = "/var/lib/rongos/workspaces/wf";
        let aid = wf_create(&mut svc, "wf-1", "project", legacy, &ws, None);
        let mut snapshot = svc.snapshot();
        snapshot.workflows.get_mut("wf-1").unwrap().workspace = legacy.into();
        snapshot.tool_grants.get_mut(&aid).unwrap().workspace = legacy.into();
        let app = dir.join("var/lib/rongos/apps/org.rongos.factory");
        let dest = app.join("workspaces/wf");
        std::fs::create_dir_all(&dest).unwrap();
        let mut wal = FactoryWal::new(app.join("factory.state.json"), 32);
        wal.compact(&snapshot).unwrap();
        let mut other = snapshot.workflows.get("wf-1").unwrap().clone();
        other.id = "wf-2".into();
        other.status = WorkItemStatus::Running { aid: 42 };
        let mut historical = other.clone();
        historical.id = "done".into();
        historical.status = WorkItemStatus::Completed;
        historical.workspace = "/var/lib/rongos/workspaces/deleted".into();
        let deleted = PathBuf::from(&historical.workspace);
        for op in [FactoryWalOp::WorkflowCreate(historical),
            FactoryWalOp::ToolGrant { aid: 99, slots: vec![], workspace: deleted.clone() },
            FactoryWalOp::WorkflowCreate(other), FactoryWalOp::ToolGrant {
            aid: 42, slots: vec![], workspace: legacy.into(),
        }] {
            snapshot.apply(&op).unwrap();
            wal.append(&snapshot, &op).unwrap();
        }
        let mut migrated = mk_svc(&app);
        let persisted = wal.load().unwrap();
        assert_eq!(Path::new(&persisted.workflows.get("done").unwrap().workspace), deleted);
        assert!(!persisted.tool_grants.contains_key(&99));
        for id in ["wf-1", "wf-2"] {
            let item = persisted.workflows.get(id).unwrap();
            assert_eq!(Path::new(&item.workspace), dest);
            assert_eq!(item.description, legacy);
        }
        for id in [aid, 42] { assert_eq!(persisted.tool_grants[&id].workspace, dest); }
        assert_eq!(migrated.proxy.grants[&aid].workspace, dest);
        migrated.runtime.exit(aid, 0);
        let result = migrated.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowAdvance {
            id: "wf-1".into(), artifact: None,
        });
        assert!(matches!(&result, FactoryResponse::Workflow(w) if w.current_stage == Stage::ArchDesign), "{result:?}");
        assert!(migrated.runtime.spawned.lock().unwrap()[0].args.contains(&dest.canonicalize().unwrap().display().to_string()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retry_redispatches_the_same_stage_and_prompt_carries_context() {
        let (dir, mut svc, ws) = wf_env("c3-retry");
        let retry = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowRetryStage { id: "wf-1".into() })
        };
        let advance = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None })
        };
        let prompt_of = |svc: &FactoryService<MockRuntimeClient, MockExec>, idx: usize| {
            svc.runtime.spawned.lock().unwrap()[idx].args.last().cloned().unwrap()
        };

        let aid1 = wf_create(&mut svc, "wf-1", "开发嵌入式心跳模块", "含 4A 评审与自动化测试", &ws, Some("embedded"));
        assert_eq!(prompt_of(&svc, 0), "[项目管理态] 需求工单 wf-1: 开发嵌入式心跳模块 — 含 4A 评审与自动化测试");

        // 运行中重试：终止旧 Agent，同一阶段重新派发
        svc.runtime.set_state(aid1, abi::AgentState::Running);
        match retry(&mut svc) {
            FactoryResponse::Workflow(item) => {
                assert_eq!(item.current_stage, Stage::ProjectMgmt);
                assert_eq!(item.status, WorkItemStatus::Running { aid: 2 });
                assert_eq!(item.last_exit, None);
                assert!(item.history.iter().any(|e| e.action == "retry"));
            }
            other => panic!("重试应成功，得到 {other:?}"),
        }
        assert_eq!(*svc.runtime.killed_trees.lock().unwrap(), vec![aid1]);

        // 异常退出后推进被拒；重试时旧 Agent 已退出，不再 kill
        svc.runtime.exit(2, 3);
        let bad = advance(&mut svc);
        assert!(matches!(bad, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{bad:?}");
        svc.runtime.log_texts.lock().unwrap().insert(2, "编译失败：缺少头文件".into());
        match retry(&mut svc) {
            FactoryResponse::Workflow(item) => assert_eq!(item.status, WorkItemStatus::Running { aid: 3 }),
            other => panic!("重试应成功，得到 {other:?}"),
        }
        assert_eq!(*svc.runtime.killed_trees.lock().unwrap(), vec![aid1]);
        let retry_prompt = prompt_of(&svc, 2);
        assert!(retry_prompt.contains("需求描述：含 4A 评审与自动化测试"), "{retry_prompt}");
        assert!(retry_prompt.contains("已登记产物：\n- 无"), "{retry_prompt}");
        assert!(retry_prompt.contains("上一次尝试（aid=2）输出尾部：\n编译失败：缺少头文件"), "{retry_prompt}");

        // 待审时不允许重试
        svc.runtime.set_state(3, abi::AgentState::Running);
        let paused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowPauseForGate { id: "wf-1".into(), gate_reason: "x".into() },
        );
        assert!(
            matches!(paused, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { .. })),
            "{paused:?}"
        );
        let denied = retry(&mut svc);
        assert!(matches!(denied, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{denied:?}");
        let _ = svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowRejectGate { id: "wf-1".into(), reason: "x".into() });

        // 正常退出后带产物推进：提示含描述、产物与上一阶段日志尾部（最多 4000 字符）
        let _ = svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowCreate {
            id: "wf-2".into(),
            space_id: "dept-1".into(),
            title: "第二个工单".into(),
            description: "描述二".into(),
            workspace: ws.to_string_lossy().into_owned(),
            line: None,
        });
        svc.runtime.exit(4, 0);
        svc.runtime.log_texts.lock().unwrap().insert(4, "日志".repeat(3000));
        match advance_wf2(&mut svc) {
            FactoryResponse::Workflow(item) => assert_eq!(item.current_stage, Stage::ArchDesign),
            other => panic!("预期推进，得到 {other:?}"),
        }
        let next_prompt = prompt_of(&svc, 4);
        assert!(
            next_prompt.starts_with("[ArchDesign] 工单 wf-2: 第二个工单\n需求描述：描述二\n产线：main\n已登记产物：\n- pm: 需求规格（markdown）/w/spec.md\n"),
            "{next_prompt}"
        );
        assert!(next_prompt.contains("上一阶段 Agent（aid=4）输出尾部：\n"));
        let tail = next_prompt.split("输出尾部：\n").nth(1).unwrap();
        assert_eq!(tail.chars().count(), 4000, "日志尾部必须截断到 4000 字符");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn advance_requires_a_normal_stage_exit() {
        let (dir, mut svc, ws) = wf_env("c3-exit");
        let aid = wf_create(&mut svc, "wf-1", "t", "d", &ws, None);
        let advance = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            svc.handle_uds(
                UdsCaller::root(None),
                FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None },
            )
        };
        let is_eagain =
            |r: &FactoryResponse| matches!(r, FactoryResponse::Err { code, .. } if *code == abi::EAGAIN);

        // 状态未知（底座查不到）-> EAGAIN
        let unknown = advance(&mut svc);
        assert!(is_eagain(&unknown), "{unknown:?}");

        // 仍在运行 / DEEP 挂起 -> EAGAIN
        for state in [abi::AgentState::Running, abi::AgentState::Suspended { deep: true }] {
            svc.runtime.set_state(aid, state);
            let busy = advance(&mut svc);
            assert!(is_eagain(&busy), "{state:?} 应被拒: {busy:?}");
        }

        // 异常退出 -> EINVAL，写明退出码
        svc.runtime.exit(aid, 2);
        let bad = advance(&mut svc);
        assert!(matches!(bad, FactoryResponse::Err { code, ref message } if code == abi::EINVAL && message.contains("异常退出") && message.contains("code=Some(2)")), "{bad:?}");

        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 1, "被拒的推进不得派发新 Agent");
        assert_eq!(svc.workflows.get("wf-1").unwrap().current_stage, Stage::ProjectMgmt);

        // 正常退出 -> 推进（换一个工单：退出记录按 aid 绑定，同一个 aid 只记一次）
        let aid2 = wf_create(&mut svc, "wf-2", "t", "d", &ws, None);
        svc.runtime.exit(aid2, 0);
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowAdvance { id: "wf-2".into(), artifact: None },
        );
        match ok {
            FactoryResponse::Workflow(item) => {
                assert_eq!(item.current_stage, Stage::ArchDesign);
                assert_eq!(item.status, WorkItemStatus::Running { aid: 3 });
            }
            other => panic!("预期推进成功，得到 {other:?}"),
        }
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unregistered_uid_is_denied_and_never_reaches_dispatch() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-uid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let ws = dir.join("workspaces").join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let caller = UdsCaller { uid: 4242, gid: 4242, pid: None };
        for req in [
            FactoryRequest::SpaceCreate(sample_space("dept-x")),
            FactoryRequest::ToolRegister(stdio_plugin("pwn", "kb.docs", "x")),
            FactoryRequest::ToolReload,
            FactoryRequest::DispatchTask {
                space_id: "dept-x".into(),
                role: RoleKind::AiCode,
                workspace: ws.to_string_lossy().into_owned(),
                prompt: "x".into(),
                extra_quota: None,
                line: None,
            },
            FactoryRequest::WorkflowAdvance { id: "wf-x".into(), artifact: None },
        ] {
            let r = svc.handle_uds(caller, req);
            assert!(matches!(r, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{r:?}");
        }
        assert!(svc.spaces.get("dept-x").is_none());
        assert!(svc.tools.get_slot("kb.docs").is_none());
        assert!(svc.runtime.spawned.lock().unwrap().is_empty());
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("未登记的 uid=4242"), "{audit}");
        assert!(audit.contains("\"actor_role\":null"), "{audit}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mapped_uid_gets_its_role_and_tool_proxy_needs_a_pid() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-mapped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let proc_dir = dir.join("proc");
        std::fs::create_dir_all(&proc_dir).unwrap();
        std::fs::write(proc_dir.join("1"), "aid=1\nparent=0\npid=5555\n").unwrap();
        let mut svc = mk_svc(&dir);
        svc.proc_dir = proc_dir;
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();

        let dev = UdsCaller { uid: 1001, gid: 1001, pid: None };
        assert!(matches!(
            svc.handle_uds(dev, FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("\"actor\":\"dev-tom\""), "{audit}");

        // 未登记的 uid 只要 pid 与 aid 吻合就能用 Tool Proxy；没有 pid 不行
        svc.proxy.grant(1, ["scm.git".to_string()], dir.join("ws"));
        assert!(matches!(
            svc.handle_uds(
                UdsCaller { uid: 4242, gid: 4242, pid: Some(5555) },
                FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
            ),
            FactoryResponse::ToolProxy(ToolProxyResponse::Tools(_))
        ));
        assert!(matches!(
            svc.handle_uds(
                UdsCaller { uid: 4242, gid: 4242, pid: None },
                FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_tokens_decide_role_and_token_add_is_admin_only() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-http-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        svc.tokens_path = Some(dir.join("tokens.toml"));

        assert!(svc.handle_http(None, FactoryRequest::SpaceList).is_err());
        assert!(svc.handle_http(Some("Bearer wrong"), FactoryRequest::SpaceList).is_err());
        assert!(svc.handle_http(Some("Basic dXNlcjp4"), FactoryRequest::SpaceList).is_err());

        // 05.3 起身份源按文件每请求重载（fail-closed）：内存表必须落在文件里才生效
        let token_file = dir.join("tokens.toml");
        svc.tokens = TokenStore::from_entries(vec![(
            sha256_hex(b"dev-token"),
            "dev-tom".into(),
            ActorRole::Developer,
        )])
        .unwrap();
        svc.tokens.save(&token_file).unwrap();
        assert!(matches!(
            svc.handle_http(
                Some("Bearer dev-token"),
                FactoryRequest::TokenAdd { actor: "mallory".into(), role: ActorRole::Admin },
            ),
            Ok(FactoryResponse::Err { code, .. }) if code == abi::EPERM
        ));
        assert!(matches!(
            svc.handle_http(Some("bearer dev-token"), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            Ok(FactoryResponse::Err { code, .. }) if code == abi::EPERM
        ));

        let issued = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::TokenAdd { actor: "alice".into(), role: ActorRole::Admin },
        );
        let token = match issued {
            FactoryResponse::Token { token } => token,
            other => panic!("预期 Token，得到 {other:?}"),
        };
        assert_eq!(token.len(), 64);
        assert!(dir.join("tokens.toml").is_file());
        let header = format!("Bearer {token}");
        assert!(matches!(
            svc.handle_http(Some(&header), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            Ok(FactoryResponse::Ok)
        ));
        assert!(matches!(
            svc.handle_http(Some(&header), FactoryRequest::SpaceList),
            Ok(FactoryResponse::Spaces(_))
        ));
        let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(!audit.contains(&token), "审计不得记录令牌原文");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn with_auth_loads_both_tables() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-with-auth-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let actors = dir.join("actors.toml");
        std::fs::write(&actors, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"architect\"\n").unwrap();
        let tokens = dir.join("tokens.toml");
        let mut store = TokenStore::empty();
        store.insert("t1", "alice".into(), ActorRole::Architect).unwrap();
        store.save(&tokens).unwrap();

        let svc = mk_svc(&dir).with_auth(&actors, Some(&tokens)).unwrap();
        assert_eq!(svc.actors.resolve(1001).unwrap().1, ActorRole::Architect);
        assert_eq!(svc.tokens.verify("t1"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(svc.tokens_path.as_deref(), Some(tokens.as_path()));

        let bare = mk_svc(&dir).with_auth(&dir.join("missing.toml"), None).unwrap();
        assert!(bare.actors.is_empty() && bare.tokens.is_empty() && bare.tokens_path.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn governance_check_answers_for_the_authenticated_caller_only() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-govcheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();

        // Developer 无 SpaceManage 权限：按认证角色裁决，审计记认证身份
        let denied = svc.handle_uds(
            UdsCaller { uid: 1001, gid: 1001, pid: None },
            FactoryRequest::GovernanceCheck { action: Action::SpaceManage, target: "space:dept-x".into() },
        );
        assert!(matches!(denied, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{denied:?}");
        let last = svc.audits.last().expect("拒绝也要落审计");
        assert_eq!(last.actor, "dev-tom");
        assert_eq!(last.actor_role, Some(ActorRole::Developer));
        assert_eq!(last.action, Action::SpaceManage);
        assert_eq!(last.target, "space:dept-x");
        assert!(!last.allowed);

        // root（uid 0）恒为 Admin：放行，审计同样记认证身份
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::GovernanceCheck { action: Action::SpaceManage, target: "space:dept-x".into() },
        );
        assert!(matches!(ok, FactoryResponse::Ok), "{ok:?}");
        let last = svc.audits.last().expect("放行也要落审计");
        assert_eq!(last.actor, "root");
        assert_eq!(last.actor_role, Some(ActorRole::Admin));
        assert!(last.allowed);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 05.1 读侧管线：启动时加载成员关系表，解析出的主体按组织回答可见域
    #[test]
    fn with_memberships_loads_the_read_side_pipeline() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-memberships-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let actors_path = dir.join("actors.toml");
        std::fs::write(&actors_path, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"developer\"\n").unwrap();
        std::fs::set_permissions(&actors_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let memberships_path = dir.join("memberships.toml");
        std::fs::write(
            &memberships_path,
            "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
             [[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"alice\"\n\
             post = \"qa\"\nnot_before = 0\npolicy_version = 1\n",
        )
        .unwrap();

        let mut svc = mk_svc(&dir);
        for (id, kind, parent) in [
            ("dept-a", SpaceKind::Department, None),
            ("proj-a", SpaceKind::Project, Some("dept-a")),
        ] {
            let mut sp = sample_space(id);
            sp.kind = kind;
            sp.parent_id = parent.map(String::from);
            svc.spaces.create(sp).unwrap();
        }
        let svc = svc
            .with_auth(&actors_path, None)
            .unwrap()
            .with_memberships(&memberships_path)
            .unwrap();

        assert_eq!(
            crate::auth::uid_visible_spaces(&svc.actors, &svc.memberships, &svc.spaces, 1001, "alpha", 1_000)
                .unwrap(),
            BTreeSet::from(["proj-a".to_string()])
        );
        assert!(
            crate::auth::uid_visible_spaces(&svc.actors, &svc.memberships, &svc.spaces, 1001, "beta", 1_000)
                .unwrap()
                .is_empty()
        );

        // 可被组写入的成员关系表让启动失败，不降级
        std::fs::set_permissions(&memberships_path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(svc.with_memberships(&memberships_path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // —— 05.2 请求路径空间强制：双组织同名岗位、列表过滤与独立签署 ——

    /// 05.2 双组织受控环境：alpha(dept-a→proj-a) 与 beta(dept-b→proj-b)。
    /// alice/carol 是 alpha 在 proj-a 的在岗 QA，dave 是 proj-a 的 PM，erin 是 proj-a 的开发，
    /// bob 是 beta 在 proj-b 的在岗 QA（与 alice 同名岗位）。返回 (目录, 服务, 工作区路径)。
    fn scoped_env(name: &str) -> (PathBuf, FactoryService<MockRuntimeClient, MockExec>, String) {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-scope-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = mk_svc(&dir);
        svc.actors = ActorDirectory::from_entries(vec![
            (1001, "alice".into(), ActorRole::Architect),
            (1002, "bob".into(), ActorRole::Architect),
            (1003, "carol".into(), ActorRole::Architect),
            (1004, "dave".into(), ActorRole::Architect),
            (1005, "erin".into(), ActorRole::Developer),
        ])
        .unwrap();
        svc.tokens = TokenStore::from_entries(vec![
            (sha256_hex(b"alice-token"), "alice".into(), ActorRole::Architect),
            (sha256_hex(b"bob-token"), "bob".into(), ActorRole::Architect),
            (sha256_hex(b"erin-token"), "erin".into(), ActorRole::Developer),
        ])
        .unwrap();
        for (id, kind, parent) in [
            ("dept-a", SpaceKind::Department, None),
            ("proj-a", SpaceKind::Project, Some("dept-a")),
            ("dept-b", SpaceKind::Department, None),
            ("proj-b", SpaceKind::Project, Some("dept-b")),
        ] {
            let mut sp = sample_space(id);
            sp.kind = kind;
            sp.parent_id = parent.map(String::from);
            svc.spaces.create(sp).unwrap();
        }
        svc.memberships.bind_department(&svc.spaces, "alpha", "dept-a").unwrap();
        svc.memberships.bind_department(&svc.spaces, "beta", "dept-b").unwrap();
        for (organization, space, principal, post) in [
            ("alpha", "proj-a", "alice", "qa"),
            ("alpha", "proj-a", "carol", "qa"),
            ("alpha", "proj-a", "dave", "pm"),
            ("alpha", "proj-a", "erin", "dev"),
            ("beta", "proj-b", "bob", "qa"),
        ] {
            svc.memberships
                .add_membership(
                    &svc.spaces,
                    factory_core::membership::MembershipRecord {
                        organization: organization.into(),
                        space: space.into(),
                        principal: principal.into(),
                        post: post.into(),
                        term: factory_core::membership::Term { not_before: 0, not_after: None },
                        policy_version: 1,
                    },
                )
                .unwrap();
        }
        (dir, svc, ws.to_string_lossy().into_owned())
    }

    fn scoped_caller(uid: u32) -> UdsCaller {
        UdsCaller { uid, gid: uid, pid: None }
    }

    /// 以 uid 身份在指定空间创建工单，返回首阶段 Agent 的 aid
    fn scoped_create(svc: &mut FactoryService<MockRuntimeClient, MockExec>, uid: u32, id: &str, space: &str, ws: &str) -> Aid {
        match svc.handle_uds(
            scoped_caller(uid),
            FactoryRequest::WorkflowCreate {
                id: id.into(),
                space_id: space.into(),
                title: "t".into(),
                description: "d".into(),
                workspace: ws.into(),
                line: None,
            },
        ) {
            FactoryResponse::Workflow(item) => match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running，得到 {other:?}"),
            },
            other => panic!("WorkflowCreate 失败: {other:?}"),
        }
    }

    /// 在 proj-a 创建工单并推进到设计门禁待审（项目管理态 → 架构设计态 → 出口门禁）
    fn scoped_to_gate(svc: &mut FactoryService<MockRuntimeClient, MockExec>, uid: u32, id: &str, ws: &str) {
        let advance = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            svc.handle_uds(scoped_caller(uid), FactoryRequest::WorkflowAdvance { id: id.into(), artifact: None })
        };
        let first = scoped_create(svc, uid, id, "proj-a", ws);
        svc.runtime.exit(first, 0);
        let second = match advance(svc) {
            FactoryResponse::Workflow(item) => match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期推进到架构设计态，得到 {other:?}"),
            },
            other => panic!("推进失败: {other:?}"),
        };
        svc.runtime.exit(second, 0);
        match advance(svc) {
            FactoryResponse::Workflow(item) => assert!(
                matches!(item.status, WorkItemStatus::AwaitingApproval { .. }),
                "预期进入设计门禁，得到 {:?}",
                item.status
            ),
            other => panic!("推进失败: {other:?}"),
        }
    }

    fn space_ids(resp: FactoryResponse) -> Vec<String> {
        match resp {
            FactoryResponse::Spaces(v) => v.into_iter().map(|s| s.id).collect(),
            other => panic!("预期 Spaces，得到 {other:?}"),
        }
    }

    fn workflow_ids(resp: FactoryResponse) -> Vec<String> {
        match resp {
            FactoryResponse::Workflows(v) => v.into_iter().map(|w| w.id).collect(),
            other => panic!("预期 Workflows，得到 {other:?}"),
        }
    }

    fn ticket_ids(resp: FactoryResponse) -> Vec<String> {
        match resp {
            FactoryResponse::Tickets(v) => v.into_iter().map(|t| t.id).collect(),
            other => panic!("预期 Tickets，得到 {other:?}"),
        }
    }

    fn scoped_asset(id: &str, space: &str) -> factory_core::assets::AssetRecord {
        factory_core::assets::AssetRecord {
            id: id.into(),
            kind: factory_core::assets::AssetKind::Component,
            name: id.into(),
            version: "1.0.0".into(),
            rel_path: format!("components/{id}"),
            source_line: "component".into(),
            shared_verified: false,
            tags: vec![],
            space_id: space.into(),
        }
    }

    #[test]
    fn space_lists_and_catalog_reads_filter_to_visible_spaces() {
        let (dir, mut svc, ws) = scoped_env("list");
        scoped_create(&mut svc, 0, "wf-a", "proj-a", &ws);
        scoped_create(&mut svc, 0, "wf-b", "proj-b", &ws);
        for (id, space) in [("t-a", "proj-a"), ("t-b", "proj-b")] {
            assert!(matches!(
                svc.handle_uds(
                    UdsCaller::root(None),
                    FactoryRequest::TicketOpen {
                        id: id.into(),
                        space_id: space.into(),
                        reporter: "customer".into(),
                        reporter_party: TicketParty::EndUser,
                        title: "t".into(),
                        detail: "d".into(),
                    }
                ),
                FactoryResponse::Ticket(_))
            );
        }
        assert!(matches!(
            svc.handle_uds(scoped_caller(1001), FactoryRequest::AssetRegister(scoped_asset("comp-a", "proj-a"))),
            FactoryResponse::Asset(_)
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(scoped_asset("comp-b", "proj-b"))),
            FactoryResponse::Asset(_)
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(scoped_asset("comp-legacy", ""))),
            FactoryResponse::Asset(_)
        ));

        // alice（QA 锚定 proj-a）只见锚定子树：不见 alpha 的部门根，更不见 beta 的任何空间
        assert_eq!(
            space_ids(svc.handle_uds(scoped_caller(1001), FactoryRequest::SpaceList)),
            vec!["proj-a".to_string()]
        );
        // root（系统管理员）不受成员层约束
        assert_eq!(
            space_ids(svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceList)),
            vec!["dept-a".to_string(), "dept-b".to_string(), "proj-a".to_string(), "proj-b".to_string()]
        );
        // HTTP 入口走同一条派发路径，结果一致
        assert_eq!(
            space_ids(svc.handle_http(Some("Bearer alice-token"), FactoryRequest::SpaceList).unwrap()),
            vec!["proj-a".to_string()]
        );
        // 工单与运行工单目录同样过滤
        assert_eq!(
            workflow_ids(svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowList)),
            vec!["wf-a".to_string()]
        );
        assert_eq!(
            ticket_ids(svc.handle_uds(scoped_caller(1001), FactoryRequest::TicketList)),
            vec!["t-a".to_string()]
        );
        // 资产目录：可见空间内的可见，外组织与无空间归属的存量资产不可见
        let assets = match svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::AssetSearch { kind: None, keyword: None, verified_only: false },
        ) {
            FactoryResponse::Assets(v) => v.into_iter().map(|a| a.id).collect::<Vec<_>>(),
            other => panic!("预期 Assets，得到 {other:?}"),
        };
        assert_eq!(assets, vec!["comp-a".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_project_same_post_reads_and_approvals_are_denied_with_audit() {
        let (dir, mut svc, ws) = scoped_env("cross");
        scoped_to_gate(&mut svc, 1001, "wf-a", &ws);
        scoped_create(&mut svc, 1002, "wf-b", "proj-b", &ws);
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::TicketOpen {
                id: "t-a".into(),
                space_id: "proj-a".into(),
                reporter: "customer".into(),
                reporter_party: TicketParty::EndUser,
                title: "t".into(),
                detail: "d".into(),
            }),
            FactoryResponse::Ticket(_)
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::TicketOpen {
                id: "t-b".into(),
                space_id: "proj-b".into(),
                reporter: "customer".into(),
                reporter_party: TicketParty::EndUser,
                title: "t".into(),
                detail: "d".into(),
            }),
            FactoryResponse::Ticket(_)
        ));

        // bob 是 beta 的在岗 QA（与 alice 同名岗位）：跨项目读 alpha 的工单被拒
        let denied_read = svc.handle_uds(scoped_caller(1002), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(
            matches!(&denied_read, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截") && message.contains("proj-a")),
            "{denied_read:?}"
        );
        // 成员层拒绝的审计目标必须带对象标识
        let read_audit = svc.audits.last().expect("跨项目读拒绝也要落审计");
        assert_eq!(read_audit.target, "workflow:wf-a");
        assert!(!read_audit.allowed);
        // 反向：alice 读 beta 的工单同样被拒
        let denied_back = svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-b".into() });
        assert!(matches!(&denied_back, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{denied_back:?}");

        // 同名岗位跨项目审批也被拒，并有审计
        let denied_approve = svc.handle_uds(scoped_caller(1002), FactoryRequest::WorkflowApproveGate { id: "wf-a".into() });
        assert!(
            matches!(&denied_approve, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{denied_approve:?}"
        );
        let last = svc.audits.last().expect("成员层拒绝也要落审计");
        assert_eq!(last.actor, "bob");
        assert_eq!(last.actor_role, Some(ActorRole::Architect));
        assert_eq!(last.target, "gate:wf-a");
        assert!(!last.allowed);
        assert!(last.reason.contains("成员拦截"), "{}", last.reason);
        // 工单状态未动
        assert!(matches!(
            svc.workflows.get("wf-a").unwrap().status,
            WorkItemStatus::AwaitingApproval { .. }
        ));

        // HTTP 入口对同一请求给出同样的拒绝
        let http_approve = svc
            .handle_http(Some("Bearer bob-token"), FactoryRequest::WorkflowApproveGate { id: "wf-a".into() })
            .unwrap();
        match (&denied_approve, &http_approve) {
            (
                FactoryResponse::Err { code: c1, message: m1 },
                FactoryResponse::Err { code: c2, message: m2 },
            ) => {
                assert_eq!(c1, c2, "HTTP 与 UDS 的拒绝码必须一致");
                assert_eq!(m1, m2, "HTTP 与 UDS 的拒绝理由必须一致");
            }
            other => panic!("两入口都应拒绝: {other:?}"),
        }

        // 跨项目解决运行工单同样被拒；自己组织内的可以
        let denied_resolve = svc.handle_uds(
            scoped_caller(1005),
            FactoryRequest::TicketResolve { id: "t-b".into(), resolution: "fixed".into() },
        );
        assert!(
            matches!(&denied_resolve, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{denied_resolve:?}"
        );
        assert!(matches!(
            svc.handle_uds(
                scoped_caller(1005),
                FactoryRequest::TicketResolve { id: "t-a".into(), resolution: "fixed".into() }
            ),
            FactoryResponse::Ticket(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submitter_cannot_self_sign_the_independent_qa_gate() {
        let (dir, mut svc, ws) = scoped_env("sign");
        scoped_to_gate(&mut svc, 1001, "wf-a", &ws);

        // 提交人 alice 即便兼任 proj-a 的在岗 QA，也不能签自己的制品
        let self_sign = svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowApproveGate { id: "wf-a".into() });
        assert!(
            matches!(&self_sign, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("独立签署")
                    && message.contains("提交人 alice 不得签署空间 proj-a 自己提交的制品")),
            "{self_sign:?}"
        );
        let last = svc.audits.last().expect("独立签署拒绝也要落审计");
        assert_eq!(last.actor, "alice");
        assert_eq!(last.target, "gate:wf-a");
        assert!(!last.allowed);
        assert!(last.reason.contains("独立签署"), "{}", last.reason);
        assert!(matches!(
            svc.workflows.get("wf-a").unwrap().status,
            WorkItemStatus::AwaitingApproval { .. }
        ));

        // 非 QA 岗位（dave 是 proj-a 的 PM）不能替别人完成独立质保签字
        let foreign = svc.handle_uds(scoped_caller(1004), FactoryRequest::WorkflowApproveGate { id: "wf-a".into() });
        assert!(
            matches!(&foreign, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("独立签署") && message.contains("不是空间 proj-a 的在岗 QA")),
            "{foreign:?}"
        );

        // 独立 QA（carol，同空间在岗、非提交人）放行
        let approved = svc.handle_uds(scoped_caller(1003), FactoryRequest::WorkflowApproveGate { id: "wf-a".into() });
        match &approved {
            FactoryResponse::Workflow(item) => {
                assert_eq!(item.current_stage, Stage::DevBuild);
                assert!(matches!(item.status, WorkItemStatus::Running { .. }), "{:?}", item.status);
            }
            other => panic!("独立 QA 应能放行: {other:?}"),
        }

        // HTTP 入口同样拒绝提交人自签
        scoped_to_gate(&mut svc, 1001, "wf-a2", &ws);
        let http_self = svc
            .handle_http(Some("Bearer alice-token"), FactoryRequest::WorkflowApproveGate { id: "wf-a2".into() })
            .unwrap();
        assert!(
            matches!(&http_self, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("独立签署")),
            "{http_self:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn membership_drift_fails_explicitly_on_the_request_path() {
        let (dir, mut svc, ws) = scoped_env("drift");
        scoped_create(&mut svc, 1001, "wf-a", "proj-a", &ws);
        // 目录漂移：成员关系锚定的空间被删掉
        svc.spaces.spaces.remove("proj-a");

        // 目录读显式失败，不悄悄缩圈
        let listed = svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowList);
        assert!(
            matches!(&listed, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("成员关系")),
            "{listed:?}"
        );
        // 单项读也显式失败（工单存在，但其空间对象已不存在）
        let single = svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(
            matches!(&single, FactoryResponse::Err { code, message }
                if *code == abi::ESRCH && message.contains("空间不存在")),
            "{single:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_tool_manifest_stops_construction() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-tools-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tools.d")).unwrap();
        std::fs::write(dir.join("tools.d").join("broken.toml"), "not = [toml").unwrap();
        let err = FactoryService::with_executor(
            MockRuntimeClient::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .err()
        .expect("工具清单写坏必须让构造失败");
        assert!(err.contains("broken.toml"), "错误文本应带文件名: {err}");
        assert!(err.contains("tools.d"), "错误文本应带目录: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_tool_directory_is_an_empty_registry() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-tools-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let svc = mk_svc(&dir);
        assert!(svc.tools.list().is_empty(), "目录不存在视为未配置工具");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `list()` 返回固定结果的底座替身；其余方法委托给 `MockRuntimeClient`。
    struct FixedListRuntime {
        inner: MockRuntimeClient,
        list_result: Result<Vec<abi::AgentInfo>, String>,
    }

    impl RuntimeClient for FixedListRuntime {
        fn spawn(&self, spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
            self.inner.spawn(spec)
        }
        fn suspend(&self, aid: abi::Aid, deep: bool) -> Result<(), String> {
            self.inner.suspend(aid, deep)
        }
        fn resume(&self, aid: abi::Aid) -> Result<(), String> {
            self.inner.resume(aid)
        }
        fn kill_tree(&self, aid: abi::Aid) -> Result<(), String> {
            self.inner.kill_tree(aid)
        }
        fn info(&self, aid: abi::Aid) -> Result<abi::AgentInfo, String> {
            self.inner.info(aid)
        }
        fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
            self.list_result.clone()
        }
        fn logs(&self, aid: abi::Aid, tail_lines: usize) -> Result<String, String> {
            self.inner.logs(aid, tail_lines)
        }
        fn wait(&self, aid: abi::Aid) -> Result<abi::ExitStatus, String> {
            self.inner.wait(aid)
        }
    }

    fn svc_with_list(
        dir: &Path,
        list_result: Result<Vec<abi::AgentInfo>, String>,
    ) -> FactoryService<FixedListRuntime, MockExec> {
        FactoryService::with_executor(
            FixedListRuntime { inner: MockRuntimeClient::default(), list_result },
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("测试目录状态可加载")
    }

    fn agent_in_space(aid: abi::Aid, space_id: &str) -> abi::AgentInfo {
        abi::AgentInfo {
            aid,
            parent: 0,
            name: format!("mock-{aid}"),
            state: abi::AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::from([("rongos.space".to_string(), space_id.to_string())]),
        }
    }

    #[test]
    fn space_archive_refuses_while_the_runtime_cannot_be_queried() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 底座查询失败：拒绝归档，空间仍在
        let mut svc = svc_with_list(&dir, Err("agentd 不可达".into()));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let refused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(
            matches!(refused, FactoryResponse::Err { code, ref message } if code == abi::EAGAIN && message.contains("agentd 不可达")),
            "{refused:?}"
        );
        assert!(svc.spaces.get("dept-x").is_some(), "拒绝归档后空间必须仍在");
        drop(svc);

        // 底座可达且该空间有活体 Agent：仍然拒绝
        let mut svc = svc_with_list(&dir, Ok(vec![agent_in_space(7, "dept-x")]));
        let busy = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(matches!(busy, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{busy:?}");
        assert!(svc.spaces.get("dept-x").is_some());
        drop(svc);

        // 底座可达且无活体 Agent：放行
        let mut svc = svc_with_list(&dir, Ok(vec![]));
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(matches!(ok, FactoryResponse::Ok), "{ok:?}");
        assert!(svc.spaces.get("dept-x").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    // —— H5：部门预算池 ——

    /// `list()` 反映已派发 Agent 的底座替身：spawn 记下配额与标签，list 按 aid 顺序返回；
    /// `Dead` 视为记录已被回收，不再列出。
    #[derive(Default)]
    struct TrackingRuntime {
        inner: MockRuntimeClient,
        states: Mutex<BTreeMap<Aid, abi::AgentState>>,
    }

    impl TrackingRuntime {
        fn set_state(&self, aid: Aid, state: abi::AgentState) {
            self.inner.set_state(aid, state);
            self.states.lock().unwrap().insert(aid, state);
        }

        fn exit(&self, aid: Aid, code: i32) {
            self.inner.exit(aid, code);
            self.states.lock().unwrap().insert(aid, abi::AgentState::Zombie);
        }
    }

    /// 测试体按 `svc.runtime.spawned` / `killed_trees` 读底座替身的记录表：转发到 `inner`。
    /// 固有的 `set_state` / `exit` 优先于这里的转发，仍会同步 `states`。
    impl std::ops::Deref for TrackingRuntime {
        type Target = MockRuntimeClient;
        fn deref(&self) -> &MockRuntimeClient {
            &self.inner
        }
    }

    impl RuntimeClient for TrackingRuntime {
        fn spawn(&self, spec: &abi::AgentSpec) -> Result<Aid, String> {
            let aid = self.inner.spawn(spec)?;
            self.states.lock().unwrap().insert(aid, abi::AgentState::Running);
            Ok(aid)
        }
        fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String> {
            self.inner.suspend(aid, deep)
        }
        fn resume(&self, aid: Aid) -> Result<(), String> {
            self.inner.resume(aid)
        }
        fn kill_tree(&self, aid: Aid) -> Result<(), String> {
            self.inner.kill_tree(aid)
        }
        fn info(&self, aid: Aid) -> Result<abi::AgentInfo, String> {
            self.inner.info(aid)
        }
        fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
            let spawned = self.inner.spawned.lock().unwrap();
            let states = self.states.lock().unwrap();
            Ok(spawned
                .iter()
                .enumerate()
                .map(|(idx, spec)| {
                    let aid = (idx + 1) as Aid;
                    abi::AgentInfo {
                        aid,
                        parent: spec.parent,
                        name: format!("tracking-{aid}"),
                        state: states.get(&aid).copied().unwrap_or(abi::AgentState::Running),
                        quota: spec.quota,
                        pid: None,
                        exit: None,
                        labels: spec.labels.clone(),
                    }
                })
                .filter(|a| a.state != abi::AgentState::Dead)
                .collect())
        }
        fn logs(&self, aid: Aid, tail_lines: usize) -> Result<String, String> {
            self.inner.logs(aid, tail_lines)
        }
        fn wait(&self, aid: Aid) -> Result<abi::ExitStatus, String> {
            self.inner.wait(aid)
        }
    }

    /// 预算测试环境：部门空间 dept-x（单 Agent 上限 100000）、工作区、账本路径（初始不存在）。
    fn budget_env(name: &str) -> (PathBuf, FactoryService<TrackingRuntime, MockExec>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("rongos-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = FactoryService::with_executor(
            TrackingRuntime::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("测试目录状态可加载");
        svc.gateway_ledger_path = dir.join("ledger.json");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        (dir, svc, ws)
    }

    fn set_budget(svc: &mut FactoryService<TrackingRuntime, MockExec>, space_id: &str, token_budget: u64) {
        let resp = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceSetBudget { space_id: space_id.into(), token_budget },
        );
        assert!(matches!(resp, FactoryResponse::Ok), "{resp:?}");
    }

    /// 派发一个 AiReq（单 Agent 配额 20000）
    fn dispatch_ai_req(
        svc: &mut FactoryService<TrackingRuntime, MockExec>,
        space_id: &str,
        ws: &Path,
    ) -> FactoryResponse {
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::DispatchTask {
                space_id: space_id.into(),
                role: RoleKind::AiReq,
                workspace: ws.to_string_lossy().into_owned(),
                prompt: "预算测试".into(),
                extra_quota: None,
                line: None,
            },
        )
    }

    fn project_space(id: &str, parent: &str) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: Some(parent.into()),
            kind: SpaceKind::Project,
            quota: Quota { tokens: 100_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    #[test]
    fn a_department_without_a_pool_dispatches_as_before() {
        let (dir, mut svc, ws) = budget_env("h5-nopool");
        // 账本文件不存在：没有池就不读它，派发照常
        let resp = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(resp, FactoryResponse::Dispatched { aid: 1, .. }), "{resp:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pool_admits_dispatches_until_the_budget_is_spoken_for() {
        let (dir, mut svc, ws) = budget_env("h5-pool");
        set_budget(&mut svc, "dept-x", 60_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        for expected_aid in 1..=3 {
            let resp = dispatch_ai_req(&mut svc, "dept-x", &ws);
            assert!(matches!(resp, FactoryResponse::Dispatched { aid, .. } if aid == expected_aid), "{resp:?}");
        }
        // 第四次：已用 0 + 在途占用 60000 + 请求 20000 > 60000
        let refused = dispatch_ai_req(&mut svc, "dept-x", &ws);
        match &refused {
            FactoryResponse::Err { code, message } => {
                assert_eq!(*code, abi::EPERM);
                assert!(message.contains("dept-x") && message.contains("预算不足"), "{message}");
            }
            other => panic!("超额派发应被拒，得到 {other:?}"),
        }
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 3, "被拒的派发不得拉起 Agent");

        // 在途 Agent 的记录被回收后，占用释放，又能派发一个
        svc.runtime.set_state(3, abi::AgentState::Dead);
        let again = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(again, FactoryResponse::Dispatched { aid: 4, .. }), "{again:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tokens_already_spent_by_a_live_agent_are_counted_once() {
        let (dir, mut svc, ws) = budget_env("h5-spent");
        set_budget(&mut svc, "dept-x", 50_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        assert!(matches!(dispatch_ai_req(&mut svc, "dept-x", &ws), FactoryResponse::Dispatched { aid: 1, .. }));
        // aid 1 已花掉 15000：账本已用 15000，它的剩余配额只有 5000
        std::fs::write(
            dir.join("ledger.json"),
            r#"{"accounts":{"1":{"parent":0,"remaining":5000,"labels":{"rongos.space":"dept-x"},"used_tokens":15000}},"space_tokens":{"dept-x":15000}}"#,
        )
        .unwrap();
        // 15000 + 5000 + 20000 = 40000 ≤ 50000；若在途按全额 20000 计则 55000 会被拒
        let resp = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(resp, FactoryResponse::Dispatched { aid: 2, .. }), "{resp:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archiving_a_space_does_not_refund_its_consumption() {
        let (dir, mut svc, ws) = budget_env("h5-archive");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-x"))),
            FactoryResponse::Ok
        ));
        set_budget(&mut svc, "dept-x", 50_000);
        std::fs::write(dir.join("ledger.json"), r#"{"space_tokens":{"proj-a":40000}}"#).unwrap();
        let refused = dispatch_ai_req(&mut svc, "proj-a", &ws);
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{refused:?}");

        // 归档项目空间：没有活体 Agent，可归档；历史消耗仍计入部门池
        let archived = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceArchive { space_id: "proj-a".into() });
        assert!(matches!(archived, FactoryResponse::Ok), "{archived:?}");
        let refused = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{refused:?}");
        let st = match svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceBudget { space_id: "dept-x".into() }) {
            FactoryResponse::Budget(st) => st,
            other => panic!("预算查询应成功，得到 {other:?}"),
        };
        assert_eq!(st.used, 40_000);
        // 重启后仍在：归档归属随状态持久化
        let mut restarted = FactoryService::with_executor(
            TrackingRuntime::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("重启后状态可加载");
        restarted.gateway_ledger_path = dir.join("ledger.json");
        let st = match restarted.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceBudget { space_id: "dept-x".into() }) {
            FactoryResponse::Budget(st) => st,
            other => panic!("重启后预算查询应成功，得到 {other:?}"),
        };
        assert_eq!(st.used, 40_000, "归档归属丢失则重启后不再计入");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_archived_space_id_cannot_be_reused_under_another_department() {
        let (dir, mut svc, _ws) = budget_env("h5-reuse");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-y"))),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-x"))),
            FactoryResponse::Ok
        ));
        let archived = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceArchive { space_id: "proj-a".into() });
        assert!(matches!(archived, FactoryResponse::Ok), "{archived:?}");

        // 跨部门复用被拒，空间不出现
        let refused = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-y")));
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{refused:?}");
        assert!(svc.spaces.get("proj-a").is_none());

        // 原部门下重建允许
        let ok = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-x")));
        assert!(matches!(ok, FactoryResponse::Ok), "{ok:?}");
        assert_eq!(svc.spaces.get("proj-a").unwrap().parent_id.as_deref(), Some("dept-x"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_space_with_child_spaces_cannot_be_archived() {
        let (dir, mut svc, _ws) = budget_env("h5-children");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-x"))),
            FactoryResponse::Ok
        ));
        let refused = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceArchive { space_id: "dept-x".into() });
        match &refused {
            FactoryResponse::Err { code, message } => {
                assert_eq!(*code, abi::EAGAIN);
                assert!(message.contains("proj-a"), "{message}");
            }
            other => panic!("有子空间时应拒绝归档，得到 {other:?}"),
        }
        assert!(svc.spaces.get("dept-x").is_some(), "被拒的归档不得删空间");
        assert!(svc.spaces.get("proj-a").is_some());
        // 先归档叶子，再归档父空间
        let leaf = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceArchive { space_id: "proj-a".into() });
        assert!(matches!(leaf, FactoryResponse::Ok), "{leaf:?}");
        let parent = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceArchive { space_id: "dept-x".into() });
        assert!(matches!(parent, FactoryResponse::Ok), "{parent:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_pool_only_counts_its_own_department() {
        let (dir, mut svc, ws) = budget_env("h5-isolation");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-y"))),
            FactoryResponse::Ok
        ));
        set_budget(&mut svc, "dept-x", 50_000);
        std::fs::write(dir.join("ledger.json"), r#"{"space_tokens":{"dept-y":900000}}"#).unwrap();
        let resp = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(resp, FactoryResponse::Dispatched { aid: 1, .. }), "{resp:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_ledger_refuses_dispatch_under_a_pool() {
        let (dir, mut svc, ws) = budget_env("h5-ledger");
        set_budget(&mut svc, "dept-x", 50_000);
        // 账本不存在
        let missing = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(missing, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{missing:?}");
        // 账本损坏
        std::fs::write(dir.join("ledger.json"), "{\"space_tokens\": [").unwrap();
        let corrupt = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(corrupt, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{corrupt:?}");
        assert!(svc.runtime.spawned.lock().unwrap().is_empty(), "读不到账本时不得拉起 Agent");
        // 账本可读后恢复派发
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let ok = dispatch_ai_req(&mut svc, "dept-x", &ws);
        assert!(matches!(ok, FactoryResponse::Dispatched { aid: 1, .. }), "{ok:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unqueryable_runtime_refuses_dispatch_under_a_pool() {
        let dir = std::env::temp_dir().join(format!("rongos-h5-runtime-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = svc_with_list(&dir, Err("agentd 不可达".into()));
        svc.gateway_ledger_path = dir.join("ledger.json");
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let set = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceSetBudget { space_id: "dept-x".into(), token_budget: 50_000 },
        );
        assert!(matches!(set, FactoryResponse::Ok), "{set:?}");
        let refused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::DispatchTask {
                space_id: "dept-x".into(),
                role: RoleKind::AiReq,
                workspace: ws.to_string_lossy().into_owned(),
                prompt: "预算测试".into(),
                extra_quota: None,
                line: None,
            },
        );
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{refused:?}");
        assert!(svc.runtime.inner.spawned.lock().unwrap().is_empty(), "底座查不到时不得拉起 Agent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unlimited_request_is_refused_under_a_pool() {
        let (dir, mut svc, _ws) = budget_env("h5-unlimited");
        set_budget(&mut svc, "dept-x", 50_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let refused = svc.check_budget("dept-x", 0);
        assert!(matches!(refused, Err(FactoryResponse::Err { code, .. }) if code == abi::EINVAL), "{refused:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_live_unlimited_agent_blocks_dispatch_under_a_pool() {
        let dir = std::env::temp_dir().join(format!("rongos-h5-unbounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        // agent_in_space 的配额是 Quota::unspecified()，即单 Agent 不限
        let mut svc = svc_with_list(&dir, Ok(vec![agent_in_space(7, "dept-x")]));
        svc.gateway_ledger_path = dir.join("ledger.json");
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let set = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceSetBudget { space_id: "dept-x".into(), token_budget: 50_000 },
        );
        assert!(matches!(set, FactoryResponse::Ok), "{set:?}");
        let refused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::DispatchTask {
                space_id: "dept-x".into(),
                role: RoleKind::AiReq,
                workspace: ws.to_string_lossy().into_owned(),
                prompt: "预算测试".into(),
                extra_quota: None,
                line: None,
            },
        );
        match &refused {
            FactoryResponse::Err { code, message } => {
                assert_eq!(*code, abi::EPERM);
                assert!(message.contains("[7]"), "{message}");
            }
            other => panic!("有不限额活体 Agent 时应拒绝，得到 {other:?}"),
        }
        assert!(svc.runtime.inner.spawned.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_workflow_is_not_created_when_the_budget_refuses_its_first_agent() {
        let (dir, mut svc, ws) = budget_env("h5-wf-create");
        set_budget(&mut svc, "dept-x", 10_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let resp = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowCreate {
                id: "wf-1".into(),
                space_id: "dept-x".into(),
                title: "t".into(),
                description: "d".into(),
                workspace: ws.to_string_lossy().into_owned(),
                line: None,
            },
        );
        assert!(matches!(resp, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{resp:?}");
        assert!(svc.workflows.get("wf-1").is_none(), "被拒的工单不得留下记录");
        assert!(svc.runtime.spawned.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn advancing_into_a_stage_the_budget_cannot_cover_is_refused() {
        let (dir, mut svc, ws) = budget_env("h5-advance");
        set_budget(&mut svc, "dept-x", 20_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let created = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowCreate {
                id: "wf-1".into(),
                space_id: "dept-x".into(),
                title: "t".into(),
                description: "d".into(),
                workspace: ws.to_string_lossy().into_owned(),
                line: None,
            },
        );
        assert!(matches!(created, FactoryResponse::Workflow(_)), "{created:?}");
        // 上一阶段正常退出；它的僵尸记录还在底座里，仍占 20000
        svc.runtime.exit(1, 0);
        let refused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None },
        );
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{refused:?}");
        let item = svc.workflows.get("wf-1").unwrap();
        assert_eq!(item.current_stage, Stage::ProjectMgmt);
        assert_eq!(item.status, WorkItemStatus::Running { aid: 1 });
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 1, "被拒的推进不得拉起新 Agent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retrying_a_stage_waits_for_the_killed_agent_to_leave_the_runtime() {
        let (dir, mut svc, ws) = budget_env("h5-retry");
        set_budget(&mut svc, "dept-x", 20_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let created = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowCreate {
                id: "wf-1".into(),
                space_id: "dept-x".into(),
                title: "t".into(),
                description: "d".into(),
                workspace: ws.to_string_lossy().into_owned(),
                line: None,
            },
        );
        assert!(matches!(created, FactoryResponse::Workflow(_)), "{created:?}");
        let retry = |svc: &mut FactoryService<TrackingRuntime, MockExec>| {
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::WorkflowRetryStage { id: "wf-1".into() })
        };

        // 旧 Agent 仍在运行：重试先终止它，但它的记录还在底座里，占用尚未释放
        svc.runtime.set_state(1, abi::AgentState::Running);
        let refused = retry(&mut svc);
        assert!(matches!(refused, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{refused:?}");
        assert_eq!(*svc.runtime.killed_trees.lock().unwrap(), vec![1]);
        assert_eq!(svc.workflows.get("wf-1").unwrap().status, WorkItemStatus::Running { aid: 1 });

        // 记录回收后重试成功
        svc.runtime.set_state(1, abi::AgentState::Dead);
        match retry(&mut svc) {
            FactoryResponse::Workflow(item) => assert_eq!(item.status, WorkItemStatus::Running { aid: 2 }),
            other => panic!("重试应成功，得到 {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_dispatches_cannot_overspend_the_pool() {
        let (dir, mut svc, ws) = budget_env("h5-concurrent");
        set_budget(&mut svc, "dept-x", 60_000);
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();
        let svc = Arc::new(Mutex::new(svc));
        let ws = ws.to_string_lossy().into_owned();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let svc = svc.clone();
                let ws = ws.clone();
                std::thread::spawn(move || {
                    let resp = svc.lock().unwrap().handle_uds(
                        UdsCaller::root(None),
                        FactoryRequest::DispatchTask {
                            space_id: "dept-x".into(),
                            role: RoleKind::AiReq,
                            workspace: ws,
                            prompt: "并发".into(),
                            extra_quota: None,
                            line: None,
                        },
                    );
                    matches!(resp, FactoryResponse::Dispatched { .. })
                })
            })
            .collect();
        // `filter` 只给出 `&JoinHandle`，`join` 要拿走所有权：先 map 出结果再数 true
        let admitted = handles.into_iter().map(|h| h.join().unwrap()).filter(|ok| *ok).count();
        assert_eq!(admitted, 3, "池 60000 只够三个 20000 的 Agent");
        assert_eq!(svc.lock().unwrap().runtime.spawned.lock().unwrap().len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setting_a_budget_needs_space_manage_and_survives_restart() {
        let (dir, mut svc, _ws) = budget_env("h5-set");
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();
        std::fs::write(dir.join("ledger.json"), "{}").unwrap();

        // Developer 没有 SpaceManage
        let denied = svc.handle_uds(
            UdsCaller { uid: 1001, gid: 1001, pid: None },
            FactoryRequest::SpaceSetBudget { space_id: "dept-x".into(), token_budget: 50_000 },
        );
        assert!(matches!(denied, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{denied:?}");
        assert_eq!(svc.budgets.pool("dept-x"), None);

        // 未知空间 / 非部门空间
        let unknown = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceSetBudget { space_id: "nope".into(), token_budget: 1 },
        );
        assert!(matches!(unknown, FactoryResponse::Err { code, .. } if code == abi::ESRCH), "{unknown:?}");
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(project_space("proj-a", "dept-x"))),
            FactoryResponse::Ok
        ));
        let not_dept = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceSetBudget { space_id: "proj-a".into(), token_budget: 1 },
        );
        assert!(matches!(not_dept, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{not_dept:?}");

        // root 设池
        set_budget(&mut svc, "dept-x", 50_000);
        assert_eq!(svc.budgets.pool("dept-x"), Some(50_000));

        // 重启后仍在
        let mut restarted = FactoryService::with_executor(
            TrackingRuntime::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("重启后状态可加载");
        assert_eq!(restarted.budgets.pool("dept-x"), Some(50_000));
        restarted.gateway_ledger_path = dir.join("ledger.json");

        // 查询项目空间：返回所属部门 dept-x 的水位
        let st = match restarted.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceBudget { space_id: "proj-a".into() },
        ) {
            FactoryResponse::Budget(st) => st,
            other => panic!("预算查询应成功，得到 {other:?}"),
        };
        assert_eq!(st.department, "dept-x");
        assert_eq!(st.pool, Some(50_000));
        assert_eq!(st.used, 0);
        assert_eq!(st.reserved, 0);
        assert_eq!(st.available, Some(50_000));
        assert!(st.unbounded.is_empty());

        // 未知空间的查询
        let unknown = restarted.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceBudget { space_id: "nope".into() },
        );
        assert!(matches!(unknown, FactoryResponse::Err { code, .. } if code == abi::ESRCH), "{unknown:?}");

        // 设 0 取消池
        set_budget(&mut restarted, "dept-x", 0);
        assert_eq!(restarted.budgets.pool("dept-x"), None);
        let st = match restarted.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceBudget { space_id: "dept-x".into() },
        ) {
            FactoryResponse::Budget(st) => st,
            other => panic!("预算查询应成功，得到 {other:?}"),
        };
        assert_eq!(st.pool, None);
        assert_eq!(st.available, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // —— 05.3 岗位会签、撤权审计与注销联动（文件化身份与成员关系源）——

    /// 文件化身份目录：alice/bob/carol/dave 是 Architect，erin 是 Developer，
    /// frank/gina 是 EndUser（frank 有成员关系、gina 没有）
    const GOV_ACTORS_TOML: &str = r#"[[actor]]
uid = 1001
name = "alice"
role = "architect"
[[actor]]
uid = 1002
name = "bob"
role = "architect"
[[actor]]
uid = 1003
name = "carol"
role = "architect"
[[actor]]
uid = 1004
name = "dave"
role = "architect"
[[actor]]
uid = 1005
name = "erin"
role = "developer"
[[actor]]
uid = 1006
name = "frank"
role = "end_user"
[[actor]]
uid = 1007
name = "gina"
role = "end_user"
"#;

    /// 成员关系条目：（组织、空间、主体、岗位、策略版本、任期失效时刻）
    type MemberSpec<'a> = (&'a str, &'a str, &'a str, &'a str, u64, Option<u64>);

    /// 写一份自洽的成员关系表（alpha=dept-a→proj-a，beta=dept-b→proj-b），供改文件模拟
    /// 岗位变化、恢复备份与目录故障。文件权限沿用默认 0644（组/其他不可写）。
    fn write_memberships_file(path: &Path, members: &[MemberSpec]) {
        let mut text = String::from(
            "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
             [[organization]]\nid = \"beta\"\ndepartments = [\"dept-b\"]\n",
        );
        for (organization, space, principal, post, version, not_after) in members {
            text.push_str(&format!(
                "[[membership]]\norganization = \"{organization}\"\nspace = \"{space}\"\nprincipal = \"{principal}\"\npost = \"{post}\"\nnot_before = 0\n"
            ));
            if let Some(until) = not_after {
                text.push_str(&format!("not_after = {until}\n"));
            }
            text.push_str(&format!("policy_version = {version}\n"));
        }
        std::fs::write(path, text).unwrap();
    }

    /// 双组织标准成员表：alice/carol 是 alpha 在 proj-a 的 QA，dave 是 PM，erin 是开发；
    /// bob 是 beta 在 proj-b 的 QA（同名岗位跨项目），frank 是 beta 的普通成员
    fn standard_members() -> Vec<MemberSpec<'static>> {
        vec![
            ("alpha", "proj-a", "alice", "qa", 1, None),
            ("alpha", "proj-a", "carol", "qa", 1, None),
            ("alpha", "proj-a", "dave", "pm", 1, None),
            ("alpha", "proj-a", "erin", "dev", 1, None),
            ("beta", "proj-b", "bob", "qa", 1, None),
            ("beta", "proj-b", "frank", "user", 1, None),
        ]
    }

    struct GovEnv {
        dir: PathBuf,
        svc: FactoryService<MockRuntimeClient, MockExec>,
        ws: String,
        actors_path: PathBuf,
        tokens_path: PathBuf,
        memberships_path: PathBuf,
    }

    /// 05.3 文件化治理环境：actors/tokens/memberships 都落文件（每请求重载的路径）
    fn governed_env(name: &str) -> GovEnv {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-gov-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = mk_svc(&dir);
        for (id, kind, parent) in [
            ("dept-a", SpaceKind::Department, None),
            ("proj-a", SpaceKind::Project, Some("dept-a")),
            ("dept-b", SpaceKind::Department, None),
            ("proj-b", SpaceKind::Project, Some("dept-b")),
        ] {
            let mut sp = sample_space(id);
            sp.kind = kind;
            sp.parent_id = parent.map(String::from);
            // 走 WAL 的 SpaceCreate（而非直接改内存表），重启重放时空间目录才在
            assert!(matches!(
                svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sp)),
                FactoryResponse::Ok
            ));
        }
        let actors_path = dir.join("actors.toml");
        std::fs::write(&actors_path, GOV_ACTORS_TOML).unwrap();
        let tokens_path = dir.join("tokens.toml");
        let mut tokens = TokenStore::empty();
        for (token, actor, role) in [
            ("alice-token", "alice", ActorRole::Architect),
            ("bob-token", "bob", ActorRole::Architect),
            ("carol-token", "carol", ActorRole::Architect),
            ("gina-token", "gina", ActorRole::EndUser),
        ] {
            tokens.insert(token, actor.into(), role).unwrap();
        }
        tokens.save(&tokens_path).unwrap();
        let memberships_path = dir.join("memberships.toml");
        write_memberships_file(&memberships_path, &standard_members());
        let svc = svc
            .with_auth(&actors_path, Some(&tokens_path))
            .unwrap()
            .with_memberships(&memberships_path)
            .unwrap();
        GovEnv {
            dir,
            svc,
            ws: ws.to_string_lossy().into_owned(),
            actors_path,
            tokens_path,
            memberships_path,
        }
    }

    /// 在同一状态目录上重启（WAL 重放 + 各目录重新加载）
    fn restart_governed(env: &GovEnv) -> FactoryService<MockRuntimeClient, MockExec> {
        mk_svc(&env.dir)
            .with_auth(&env.actors_path, Some(&env.tokens_path))
            .unwrap()
            .with_memberships(&env.memberships_path)
            .unwrap()
    }

    /// 拒绝类 `revoked` 审计（reason 带归档标签 revoked）
    fn revoked_audits(svc: &FactoryService<MockRuntimeClient, MockExec>) -> Vec<&GovernanceAudit> {
        svc.audits
            .iter()
            .filter(|a| !a.allowed && a.reason.contains(AUDIT_LABEL_REVOKED))
            .collect()
    }

    fn audits_of(svc: &mut FactoryService<MockRuntimeClient, MockExec>, caller: UdsCaller) -> Vec<GovernanceAudit> {
        match svc.handle_uds(caller, FactoryRequest::AuditList) {
            FactoryResponse::Audits(v) => v,
            other => panic!("预期 Audits，得到 {other:?}"),
        }
    }

    fn efficiency_of(svc: &mut FactoryService<MockRuntimeClient, MockExec>, caller: UdsCaller) -> EfficiencySnapshot {
        match svc.handle_uds(caller, FactoryRequest::EfficiencyReport) {
            FactoryResponse::Efficiency(s) => s,
            other => panic!("预期 Efficiency，得到 {other:?}"),
        }
    }

    #[test]
    fn independent_qa_countersign_is_ledgered_audited_and_queryable() {
        let mut env = governed_env("countersign");
        scoped_to_gate(&mut env.svc, 1001, "wf-a", &env.ws);
        assert!(env.svc.countersigns.entries().is_empty(), "会签前台账为空");

        // carol 是 proj-a 在岗 QA（非提交人 alice）：独立会签成功并登记台账
        let approved = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::WorkflowApproveGate { id: "wf-a".into() },
        );
        assert!(
            matches!(&approved, FactoryResponse::Workflow(w) if matches!(w.status, WorkItemStatus::Running { .. })),
            "{approved:?}"
        );
        let entries = env.svc.countersigns.entries().to_vec();
        assert_eq!(entries.len(), 1, "一次独立会签记一条台账");
        let record = &entries[0];
        assert_eq!(
            (
                record.principal.as_str(),
                record.post.as_str(),
                record.space_id.as_str(),
                record.object.as_str()
            ),
            ("carol", "qa", "proj-a", "wf-a")
        );
        assert!(record.ts_ms > 0, "会签时间必须记录");

        // 归档标签 independent-qa 落在审计 reason 里，并已落盘可被按标签检索
        let audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.reason.contains(AUDIT_LABEL_INDEPENDENT_QA))
            .expect("会签成功须有 independent-qa 审计");
        assert_eq!((audit.actor.as_str(), audit.target.as_str()), ("carol", "gate:wf-a"));
        let log = std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap();
        assert!(log.contains(AUDIT_LABEL_INDEPENDENT_QA), "{log}");

        // 查询：Admin 全量；非 Admin 按可见域过滤（beta 的 bob 看不到 alpha 的会签）
        let all = match env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::CountersignList) {
            FactoryResponse::Countersigns(v) => v,
            other => panic!("预期 Countersigns，得到 {other:?}"),
        };
        assert_eq!(all, entries);
        let carol_view = match env.svc.handle_uds(scoped_caller(1003), FactoryRequest::CountersignList) {
            FactoryResponse::Countersigns(v) => v,
            other => panic!("预期 Countersigns，得到 {other:?}"),
        };
        assert_eq!(carol_view.len(), 1, "本组织可见域内的会签可见");
        let bob_view = match env.svc.handle_uds(scoped_caller(1002), FactoryRequest::CountersignList) {
            FactoryResponse::Countersigns(v) => v,
            other => panic!("预期 Countersigns，得到 {other:?}"),
        };
        assert!(bob_view.is_empty(), "外组织的会签不可见");

        // WAL-first 持久化：重启重放后台账仍在
        let restarted = restart_governed(&env);
        assert_eq!(restarted.countersigns.entries(), entries.as_slice());
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    fn templates_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        template_id: Option<&str>,
    ) -> Vec<WorkflowTemplate> {
        match svc.handle_uds(caller, FactoryRequest::TemplateList { template_id: template_id.map(str::to_string) }) {
            FactoryResponse::Templates(v) => v,
            other => panic!("预期 Templates，得到 {other:?}"),
        }
    }

    fn instances_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        instance_id: Option<&str>,
    ) -> Vec<TemplateInstance> {
        match svc.handle_uds(caller, FactoryRequest::TemplateInstanceList { instance_id: instance_id.map(str::to_string) }) {
            FactoryResponse::TemplateInstances(v) => v,
            other => panic!("预期 TemplateInstances，得到 {other:?}"),
        }
    }

    /// 07.1 模板注册：入库校验失败只拒本次、跨组织注册被成员层拦截、
    /// 查询按可见域过滤、同 ID 多版本共存、WAL-first 持久化重启后仍在。
    #[test]
    fn templates_register_validate_scope_and_survive_restart() {
        let mut env = governed_env("templates");
        let tpl = |id: &str, version: &str, space: &str| WorkflowTemplate {
            id: id.into(),
            version: version.into(),
            organization: "alpha".into(),
            space_id: space.into(),
            nodes: vec![factory_core::workflow_template::TemplateNodeDef {
                step_id: "a".into(),
                name: "步骤 a".into(),
                required_predecessors: vec![],
                requires_approval: false,
                timeout_ms: None,
                compensation_step: None,
                max_attempts: None,
                role: None,
            }],
            edges: vec![],
        };

        // alice（Architect，alpha/proj-a 可见）注册 proj-a 的模板：成功并留放行审计
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateRegister(tpl("line-a", "1.0.0", "proj-a")),
        );
        let FactoryResponse::Template(stored) = resp else { panic!("{resp:?}") };
        assert_eq!((stored.id.as_str(), stored.version.as_str()), ("line-a", "1.0.0"));
        let audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == "template:line-a@1.0.0")
            .expect("模板注册须有放行审计");
        assert_eq!(audit.actor, "alice");

        // 同 ID 新版本注册：多版本共存
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::TemplateRegister(tpl("line-a", "2.0.0", "proj-a"))),
            FactoryResponse::Template(_)
        ));

        // 跨组织（beta 的 bob）在 proj-a 注册模板：成员层拦截并留审计
        let cross = env.svc.handle_uds(
            scoped_caller(1002),
            FactoryRequest::TemplateRegister(tpl("line-b", "1.0.0", "proj-a")),
        );
        assert!(
            matches!(&cross, FactoryResponse::Err { code, message } if *code == abi::EPERM && message.contains("成员拦截")),
            "{cross:?}"
        );
        assert!(env.svc.templates.get("line-b", "1.0.0").is_none(), "被拒的注册不得进内存");

        // 入库校验失败只拒本次：悬空边不落盘、不停机
        let mut dangling = tpl("line-c", "1.0.0", "proj-a");
        dangling.edges = vec![factory_core::workflow_template::TemplateEdge { from: "a".into(), to: "ghost".into() }];
        let invalid = env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::TemplateRegister(dangling));
        assert!(
            matches!(&invalid, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("悬空")),
            "{invalid:?}"
        );
        assert!(
            env.svc.wal.load().unwrap().templates.get("line-c", "1.0.0").is_none(),
            "被拒的模板不得落盘"
        );
        assert!(!env.svc.is_halted(), "校验失败不是落盘失败，不得停机");

        // 查询：Admin 全量；alice（proj-a 可见）两条都在；bob（beta）看不到 alpha 的模板
        let admin_view = templates_of(&mut env.svc, UdsCaller::root(None), None);
        let ids: Vec<String> = admin_view.iter().map(|t| format!("{}@{}", t.id, t.version)).collect();
        assert_eq!(ids, vec!["line-a@1.0.0", "line-a@2.0.0"]);
        assert_eq!(templates_of(&mut env.svc, scoped_caller(1001), None).len(), 2, "可见域内的模板可见");
        assert!(templates_of(&mut env.svc, scoped_caller(1002), None).is_empty(), "外组织的模板不可见");
        // 按模板 ID 过滤
        assert_eq!(templates_of(&mut env.svc, scoped_caller(1001), Some("line-a")).len(), 2);
        assert!(templates_of(&mut env.svc, scoped_caller(1001), Some("nope")).is_empty());

        // 注册审计对同域成员可见（target 按模板反查到 proj-a 可见域）
        let carol_audits = audits_of(&mut env.svc, scoped_caller(1003));
        assert!(
            carol_audits.iter().any(|a| a.target == "template:line-a@1.0.0"),
            "模板注册审计应外泄给同可见域成员"
        );

        // WAL-first 持久化：重启重放后模板仍在，被拒的仍不在
        let restarted = restart_governed(&env);
        assert!(restarted.templates.get("line-a", "1.0.0").is_some());
        assert!(restarted.templates.get("line-a", "2.0.0").is_some());
        assert!(restarted.templates.get("line-c", "1.0.0").is_none());
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.1 模板实例端到端：并行推进与汇合、审批节点 `may_sign` 拒绝自签/放行独立 QA、
    /// 超时补偿与重试、重复回调拒绝、引擎审计入 daemon 审计流、WAL 重放只读一致。
    #[test]
    fn template_instances_drive_join_signoff_timeout_and_audits() {
        use factory_core::workflow_template::{
            TemplateEdge, TemplateNodeDef, TemplateNodeStatus, AUDIT_LABEL_TEMPLATE_COMPENSATION,
            AUDIT_LABEL_TEMPLATE_DUPLICATE, AUDIT_LABEL_TEMPLATE_JOIN, AUDIT_LABEL_TEMPLATE_RETRY,
            AUDIT_LABEL_TEMPLATE_TIMEOUT,
        };
        let mut env = governed_env("template-instances");

        let node = |step: &str, preds: &[&str], approval: bool, timeout_ms: Option<u64>, compensation: Option<&str>, max_attempts: Option<u32>| TemplateNodeDef {
            step_id: step.into(),
            name: format!("步骤 {step}"),
            required_predecessors: preds.iter().map(|s| s.to_string()).collect(),
            requires_approval: approval,
            timeout_ms,
            compensation_step: compensation.map(str::to_string),
            max_attempts,
            role: None,
        };
        let tpl = WorkflowTemplate {
            id: "gate-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                node("start", &[], false, None, None, None),
                node("left", &["start"], false, None, None, None),
                node("right", &["start"], false, None, None, None),
                node("review", &["left", "right"], true, Some(1), Some("rollback"), Some(2)),
                node("rollback", &[], false, None, None, None),
                node("final", &["review"], false, None, None, None),
            ],
            edges: vec![
                TemplateEdge { from: "start".into(), to: "left".into() },
                TemplateEdge { from: "start".into(), to: "right".into() },
                TemplateEdge { from: "left".into(), to: "review".into() },
                TemplateEdge { from: "right".into(), to: "review".into() },
                TemplateEdge { from: "review".into(), to: "final".into() },
            ],
        };
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::TemplateRegister(tpl)),
            FactoryResponse::Template(_)
        ));

        // 创建实例：author 取认证主体，入口 start 就绪
        let started = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceStart {
                instance_id: "inst-a".into(),
                template_id: "gate-line".into(),
                version: "1.0.0".into(),
            },
        );
        let FactoryResponse::TemplateInstance(inst) = started else { panic!("{started:?}") };
        assert_eq!(inst.author, "alice");
        assert_eq!(inst.nodes["start"].status, TemplateNodeStatus::Running);
        // 未知模板：ESRCH；跨组织创建：成员拦截；重复实例 ID：EINVAL 且不落盘
        let missing = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceStart {
                instance_id: "inst-x".into(),
                template_id: "gate-line".into(),
                version: "9.9.9".into(),
            },
        );
        assert!(matches!(&missing, FactoryResponse::Err { code, .. } if *code == abi::ESRCH), "{missing:?}");
        let foreign_start = env.svc.handle_uds(
            scoped_caller(1002),
            FactoryRequest::TemplateInstanceStart {
                instance_id: "inst-f".into(),
                template_id: "gate-line".into(),
                version: "1.0.0".into(),
            },
        );
        assert!(
            matches!(&foreign_start, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{foreign_start:?}"
        );
        let dup_start = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceStart {
                instance_id: "inst-a".into(),
                template_id: "gate-line".into(),
                version: "1.0.0".into(),
            },
        );
        assert!(matches!(&dup_start, FactoryResponse::Err { code, .. } if *code == abi::EINVAL), "{dup_start:?}");

        // 并行推进：start 完成后 left/right 同时就绪；等齐 left+right 才汇合激活 review
        let done_a = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, step: &str| {
            svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-a".into(), step_id: step.into() },
            )
        };
        let FactoryResponse::TemplateInstance(inst) = done_a(&mut env.svc, "start") else { panic!() };
        assert_eq!(inst.nodes["left"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["right"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Pending);
        let FactoryResponse::TemplateInstance(inst) = done_a(&mut env.svc, "left") else { panic!() };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Pending, "只到齐一半前驱不得汇合");
        let FactoryResponse::TemplateInstance(inst) = done_a(&mut env.svc, "right") else { panic!() };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Running);
        let join = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.reason.contains(AUDIT_LABEL_TEMPLATE_JOIN))
            .expect("分支汇合须有审计");
        assert_eq!((join.actor.as_str(), join.target.as_str()), ("alice", "template:gate-line@1.0.0#review"));

        // 审批节点：完成工作后进入 AwaitingApproval，不自动放行
        let FactoryResponse::TemplateInstance(inst) = done_a(&mut env.svc, "review") else { panic!() };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval);
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Pending);

        // 提交人 alice（同时是 QA）自签：走同门禁 `may_sign` 独立签署路径被拒并留 self-or-foreign 审计
        let self_sign = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-a".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&self_sign, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("独立签署") && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{self_sign:?}"
        );
        let denial = env.svc.audits.last().unwrap();
        assert!(!denial.allowed);
        assert_eq!((denial.actor.as_str(), denial.target.as_str()), ("alice", "instance:inst-a#review"));
        // 非 QA 岗位（dave 是 pm）同样被拒
        let foreign_approver = env.svc.handle_uds(
            scoped_caller(1004),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-a".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&foreign_approver, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{foreign_approver:?}"
        );

        // 独立 QA carol 放行：审批节点完成，final 就绪并完成收口
        let approval = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-a".into(), step_id: "review".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = approval else { panic!("{approval:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Completed);
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Running);
        let FactoryResponse::TemplateInstance(inst) = done_a(&mut env.svc, "final") else { panic!() };
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Completed);
        assert!(inst.completed_at_ms.is_some(), "全部完成后收口");

        // 重复回调：拒绝 EINVAL 并留重复回调审计（不改状态）
        let dup_cb = done_a(&mut env.svc, "final");
        assert!(
            matches!(&dup_cb, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("重复完成回调")),
            "{dup_cb:?}"
        );
        let dup_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.reason.contains(AUDIT_LABEL_TEMPLATE_DUPLICATE))
            .expect("重复回调须有审计");
        assert_eq!((dup_audit.actor.as_str(), dup_audit.target.as_str()), ("alice", "template:gate-line@1.0.0#final"));

        // 第二个实例：推进到审批等待后超时 → 不自动推进审批，触发补偿步骤 rollback
        let start_b = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceStart {
                instance_id: "inst-b".into(),
                template_id: "gate-line".into(),
                version: "1.0.0".into(),
            },
        );
        assert!(matches!(start_b, FactoryResponse::TemplateInstance(_)), "{start_b:?}");
        for step in ["start", "left", "right"] {
            let resp = env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-b".into(), step_id: step.into() },
            );
            assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{step}: {resp:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        let tick = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceTick { instance_id: "inst-b".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = tick else { panic!("{tick:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::TimedOut);
        assert_eq!(inst.nodes["review"].attempt, 1);
        assert_eq!(inst.nodes["rollback"].status, TemplateNodeStatus::Running, "超时触发补偿步骤");
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Pending, "超时不自动推进审批/下游");

        // 超时后审批放行被拒（审批节点超时不视为放行）
        let late_approve = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-b".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&late_approve, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("超时")),
            "{late_approve:?}"
        );

        // 完成补偿后可重试：尝试号递增 1 → 2
        let comp_done = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-b".into(), step_id: "rollback".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = comp_done else { panic!("{comp_done:?}") };
        assert_eq!(inst.nodes["rollback"].status, TemplateNodeStatus::Completed);
        let retry = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeRetry { instance_id: "inst-b".into(), step_id: "review".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = retry else { panic!("{retry:?}") };
        assert_eq!(inst.nodes["review"].attempt, 2);
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Running);

        // 再次超时：补偿步骤已执行且无上限 → 标记待补偿；已达最大尝试次数不得再重试
        std::thread::sleep(std::time::Duration::from_millis(5));
        let tick2 = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceTick { instance_id: "inst-b".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = tick2 else { panic!("{tick2:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::TimedOut);
        assert_eq!(inst.nodes["review"].attempt, 2);
        assert!(inst.nodes["review"].needs_compensation, "补偿步骤无法再次执行 → 标记待补偿");
        let retry_again = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeRetry { instance_id: "inst-b".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&retry_again, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("最大尝试次数")),
            "{retry_again:?}"
        );

        // 9.05 审计从系统可观测：内存审计流与 audit.jsonl 都含汇合/超时/重试/重复回调/补偿与自签拒绝
        let log = std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap();
        for label in [
            AUDIT_LABEL_TEMPLATE_JOIN,
            AUDIT_LABEL_TEMPLATE_TIMEOUT,
            AUDIT_LABEL_TEMPLATE_RETRY,
            AUDIT_LABEL_TEMPLATE_DUPLICATE,
            AUDIT_LABEL_TEMPLATE_COMPENSATION,
            AUDIT_LABEL_SELF_OR_FOREIGN,
        ] {
            assert!(log.contains(label), "audit.jsonl 缺 {label}:\n{log}");
            assert!(env.svc.audits.iter().any(|a| a.reason.contains(label)), "内存审计流缺 {label}");
        }
        assert!(env.svc.audits.iter().any(|a| !a.allowed && a.reason.contains(AUDIT_LABEL_SELF_OR_FOREIGN)));
        // 引擎审计目标按模板反查空间：同可见域成员可读
        let carol_audits = audits_of(&mut env.svc, scoped_caller(1003));
        assert!(
            carol_audits.iter().any(|a| a.reason.contains(AUDIT_LABEL_TEMPLATE_JOIN)),
            "引擎审计须对同可见域成员可见"
        );

        // 查询按可见域过滤：Admin 全量；alice 同域可见 2；bob（beta）不可见；可按实例 ID 过滤
        assert_eq!(instances_of(&mut env.svc, UdsCaller::root(None), None).len(), 2);
        assert_eq!(instances_of(&mut env.svc, scoped_caller(1001), None).len(), 2);
        assert!(instances_of(&mut env.svc, scoped_caller(1002), None).is_empty());
        let filtered = instances_of(&mut env.svc, scoped_caller(1001), Some("inst-a"));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].instance_id, "inst-a");
        assert!(instances_of(&mut env.svc, scoped_caller(1001), Some("nope")).is_empty());

        // WAL-first：重启重放后实例一致、查询仍可见（深重启语义 07.3）
        let before = env.svc.template_instances.clone();
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.template_instances, before);
        let after = instances_of(&mut restarted, UdsCaller::root(None), None);
        assert_eq!(after.len(), 2);
        assert_eq!(after[0].instance_id, "inst-a");
        assert!(after[0].completed_at_ms.is_some());
        assert_eq!(after[1].nodes["review"].status, TemplateNodeStatus::TimedOut);
        assert_eq!(after[1].nodes["review"].attempt, 2);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.2 测试环境：双步骤链模板（a → b，b 以 a 为必需前驱）+ 实例
    fn event_chain_env(name: &str, instance_id: &str) -> GovEnv {
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeDef};
        let mut env = governed_env(name);
        let node = |step: &str, preds: &[&str]| TemplateNodeDef {
            step_id: step.into(),
            name: format!("步骤 {step}"),
            required_predecessors: preds.iter().map(|s| s.to_string()).collect(),
            requires_approval: false,
            timeout_ms: None,
            compensation_step: None,
            max_attempts: None,
            role: None,
        };
        let tpl = WorkflowTemplate {
            id: "evt-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![node("a", &[]), node("b", &["a"])],
            edges: vec![TemplateEdge { from: "a".into(), to: "b".into() }],
        };
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::TemplateRegister(tpl)),
            FactoryResponse::Template(_)
        ));
        assert!(
            matches!(
                env.svc.handle_uds(
                    scoped_caller(1001),
                    FactoryRequest::TemplateInstanceStart {
                        instance_id: instance_id.into(),
                        template_id: "evt-line".into(),
                        version: "1.0.0".into(),
                    },
                ),
                FactoryResponse::TemplateInstance(_)
            ),
            "实例创建必须成功"
        );
        env
    }

    fn deliver_event(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        uid: u32,
        event_id: &str,
        causal_id: Option<&str>,
        workflow_id: &str,
        step: &str,
        attempt: u32,
        payload: &str,
    ) -> FactoryResponse {
        svc.handle_uds(
            scoped_caller(uid),
            FactoryRequest::WorkflowEventDeliver {
                event_id: event_id.into(),
                causal_id: causal_id.map(str::to_string),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                workflow_id: workflow_id.into(),
                step: step.into(),
                attempt,
                payload: payload.into(),
            },
        )
    }

    fn pull_events(svc: &mut FactoryService<MockRuntimeClient, MockExec>, uid: u32, after: u64, limit: u32) -> FactoryResponse {
        svc.handle_uds(scoped_caller(uid), FactoryRequest::WorkflowEventPull { after, limit })
    }

    /// 6.02：同一事件重复/延迟投递不重复创建业务成果（replayed 审计 N−1 条），
    /// 同幂等键异文拒绝（digest-conflict）且状态不变。
    #[test]
    fn event_redelivery_replays_and_digest_conflicts_leave_one_outcome() {
        use factory_core::workflow_event::{AUDIT_LABEL_EVENT_DIGEST_CONFLICT, AUDIT_LABEL_EVENT_REPLAYED};
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("event-replay", "inst-e");

        // 首次投递：应用（业务成果 = 步骤 a 完成、b 就绪），事件与结果同事务落盘
        let first = deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-e", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, released } = first else { panic!("{first:?}") };
        assert_eq!(status, EventDeliveryStatus::Applied);
        assert!(released.is_empty());
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        assert_eq!(instance.nodes["b"].status, TemplateNodeStatus::Running);
        assert_eq!(env.svc.events.len(), 1);
        let wal_text = std::fs::read_to_string(env.dir.join("factory.state.wal.jsonl")).unwrap();
        assert!(wal_text.contains("WorkflowEventCommit"), "事件必须与业务结果同条 WAL 落盘: {wal_text}");

        // 同一事件重投两次：回放原结果，不重复创建业务成果
        for redelivery in ["evt-a-1", "evt-a-1b-late"] {
            let resp = deliver_event(&mut env.svc, 1001, redelivery, None, "inst-e", "a", 1, "artifact-a-v1");
            let FactoryResponse::EventDelivery { status, instance, released } = resp else { panic!("{resp:?}") };
            assert_eq!(status, EventDeliveryStatus::Replayed, "{redelivery}");
            assert!(released.is_empty());
            assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        }
        assert_eq!(env.svc.events.len(), 1, "重投不得新增事件条目");
        let inst = env.svc.template_instances.get("inst-e").unwrap();
        assert_eq!(
            inst.events.iter().filter(|e| e.step_id == "a" && e.action == "complete").count(),
            1,
            "业务成果仅 1 个（步骤 a 的完成事件只落一次）"
        );
        let replayed: Vec<_> = env
            .svc
            .audits
            .iter()
            .filter(|a| a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED))
            .collect();
        assert_eq!(replayed.len(), 2, "重投 N=3 次 → replayed 审计 N−1=2 条");
        assert!(replayed[0].reason.contains("evt-a-1") && replayed[0].reason.contains("原事件 evt-a-1"), "{}", replayed[0].reason);
        assert!(replayed.iter().all(|a| a.allowed), "回放是成功路径，不是拒绝");

        // 同幂等键异文：digest-conflict 拒绝且状态不变
        let before = env.svc.template_instances.get("inst-e").unwrap().clone();
        let conflict = deliver_event(&mut env.svc, 1001, "evt-a-evil", None, "inst-e", "a", 1, "artifact-a-TAMPERED");
        assert!(
            matches!(&conflict, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("digest-conflict")),
            "{conflict:?}"
        );
        let denied = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.reason.starts_with(AUDIT_LABEL_EVENT_DIGEST_CONFLICT))
            .expect("冲突须留 digest-conflict 审计");
        assert!(!denied.allowed && denied.target == "event:evt-a-evil", "{}", denied.reason);
        assert!(denied.reason.contains("inst-e") && denied.reason.contains('a'), "审计须带幂等键: {}", denied.reason);
        assert_eq!(env.svc.template_instances.get("inst-e").unwrap(), &before, "冲突不得改状态");
        assert_eq!(env.svc.events.len(), 1);

        // 尝试号与实例步骤当前尝试号不一致：拒绝（幂等键与引擎尝试号对齐）
        let mismatch = deliver_event(&mut env.svc, 1001, "evt-b-7", None, "inst-e", "b", 7, "artifact-b-v1");
        assert!(
            matches!(&mismatch, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("尝试号")),
            "{mismatch:?}"
        );
        // 工单（实例）不存在：ESRCH
        let missing = deliver_event(&mut env.svc, 1001, "evt-x", None, "ghost", "a", 1, "p");
        assert!(matches!(&missing, FactoryResponse::Err { code, .. } if *code == abi::ESRCH), "{missing:?}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 6.02：乱序投递先等前驱，前驱就绪后按序补投。
    #[test]
    fn out_of_order_delivery_waits_for_the_predecessor_then_releases_in_order() {
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("event-order", "inst-o");

        // 子事件（b，因果前驱 evt-a-1）先到：不投递，等待前驱
        let early = deliver_event(&mut env.svc, 1001, "evt-b-1", Some("evt-a-1"), "inst-o", "b", 1, "artifact-b-v1");
        assert!(
            matches!(&early, FactoryResponse::Err { code, message } if *code == abi::EAGAIN && message.contains("evt-a-1")),
            "{early:?}"
        );
        assert_eq!(env.svc.events.len(), 0, "前驱未就绪不得有任何提交");
        assert_eq!(env.svc.template_instances.get("inst-o").unwrap().nodes["b"].status, TemplateNodeStatus::Pending);

        // 前驱到达：应用并按序补投子事件
        let parent = deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-o", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, released } = parent else { panic!("{parent:?}") };
        assert_eq!(status, EventDeliveryStatus::Applied);
        assert_eq!(released, vec!["evt-b-1".to_string()], "前驱就绪后按序补投");
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        assert_eq!(instance.nodes["b"].status, TemplateNodeStatus::Completed, "补投的子事件完成步骤 b");
        assert_eq!(env.svc.events.len(), 2);
        assert!(env.svc.events.seq_of("evt-a-1").unwrap() < env.svc.events.seq_of("evt-b-1").unwrap(), "按序投递：前驱序号在前");

        // 补投后的重投（延迟投递）：回放原结果，不重复创建
        let late = deliver_event(&mut env.svc, 1001, "evt-b-1", Some("evt-a-1"), "inst-o", "b", 1, "artifact-b-v1");
        let FactoryResponse::EventDelivery { status, .. } = late else { panic!("{late:?}") };
        assert_eq!(status, EventDeliveryStatus::Replayed);
        assert_eq!(env.svc.events.len(), 2);
        let inst = env.svc.template_instances.get("inst-o").unwrap();
        assert_eq!(inst.events.iter().filter(|e| e.action == "complete").count(), 2, "恰好 a、b 两次完成");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 归档：重启（WAL 重放）后重投只产生一项业务成果。
    #[test]
    fn redelivery_after_restart_yields_a_single_outcome() {
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("event-restart", "inst-r");
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-r", "a", 1, "artifact-a-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));

        // 重启：WAL 重放恢复事件日志与回执
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.events.len(), 1, "事件日志必须随 WAL 重放恢复");
        assert!(restarted.pending_events.is_empty(), "持留队列是传输层状态，重启清空");

        // 重启后重投：回放原结果，仍只有一项业务成果
        let resp = deliver_event(&mut restarted, 1001, "evt-a-1", None, "inst-r", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, .. } = resp else { panic!("{resp:?}") };
        assert_eq!(status, EventDeliveryStatus::Replayed);
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        assert_eq!(restarted.events.len(), 1);
        let inst = restarted.template_instances.get("inst-r").unwrap();
        assert_eq!(inst.events.iter().filter(|e| e.step_id == "a" && e.action == "complete").count(), 1);
        let wal_text = std::fs::read_to_string(env.dir.join("factory.state.wal.jsonl")).unwrap();
        assert_eq!(wal_text.matches("WorkflowEventCommit").count(), 1, "同幂等键只落一次事件提交");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 订阅面：游标增量拉取（游标前移后不重发已确认事件），按可见域过滤，
    /// 响应不暴露 WAL 物理文件（路径或原始 WAL 记录格式）。
    #[test]
    fn subscription_pulls_incrementally_by_cursor_and_hides_the_wal() {
        let mut env = event_chain_env("event-pull", "inst-p");

        // 提交三条事件：inst-p 的 a、b，再开一个实例提交一条
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-p", "a", 1, "artifact-a-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-b-1", Some("evt-a-1"), "inst-p", "b", 1, "artifact-b-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateInstanceStart {
                    instance_id: "inst-q".into(),
                    template_id: "evt-line".into(),
                    version: "1.0.0".into(),
                },
            ),
            FactoryResponse::TemplateInstance(_)
        ));
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-q-1", None, "inst-q", "a", 1, "artifact-q-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));

        // 游标增量拉取：0 起分页，游标前移后不重发已确认事件
        let page1 = pull_events(&mut env.svc, 1001, 0, 2);
        let FactoryResponse::EventLog { entries, next_cursor } = page1 else { panic!() };
        assert_eq!(entries.iter().map(|e| e.event.event_id.as_str()).collect::<Vec<_>>(), vec!["evt-a-1", "evt-b-1"]);
        assert_eq!(next_cursor, 2);
        let page2 = pull_events(&mut env.svc, 1001, 2, 2);
        let FactoryResponse::EventLog { entries, next_cursor } = page2 else { panic!() };
        assert_eq!(entries.iter().map(|e| e.event.event_id.as_str()).collect::<Vec<_>>(), vec!["evt-q-1"]);
        assert_eq!(next_cursor, 3);
        let drained = pull_events(&mut env.svc, 1001, 3, 8);
        let FactoryResponse::EventLog { entries, next_cursor } = drained else { panic!() };
        assert!(entries.is_empty());
        assert_eq!(next_cursor, 3, "没有新条目时游标不动");
        // 新事件提交后才出现
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-q-2", Some("evt-q-1"), "inst-q", "b", 1, "artifact-q-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        let page3 = pull_events(&mut env.svc, 1001, 3, 8);
        let FactoryResponse::EventLog { entries, next_cursor } = page3 else { panic!() };
        assert_eq!(entries.iter().map(|e| e.event.event_id.as_str()).collect::<Vec<_>>(), vec!["evt-q-2"]);
        assert_eq!(next_cursor, 4);

        // 可见域过滤：bob（beta 组织）看不到 alpha 空间的事件
        let foreign = pull_events(&mut env.svc, 1002, 0, 8);
        let FactoryResponse::EventLog { entries, next_cursor } = foreign else { panic!() };
        assert!(entries.is_empty());
        assert_eq!(next_cursor, 0);

        // 外部订阅面不暴露 WAL：响应序列化不含 WAL 路径、后缀或原始 WAL 记录格式
        let resp = serde_json::to_string(&pull_events(&mut env.svc, 1001, 0, 8)).unwrap();
        assert!(!resp.contains("wal"), "订阅响应不得含 WAL 字样: {resp}");
        assert!(!resp.contains("jsonl"), "订阅响应不得含 WAL 文件后缀: {resp}");
        let dir_text = env.dir.to_string_lossy();
        assert!(!resp.contains(dir_text.as_ref()), "订阅响应不得暴露状态目录路径");
        for op_tag in ["SpaceCreate", "TemplateInstanceStart", "TemplateInstanceState", "ToolGrant"] {
            assert!(!resp.contains(op_tag), "订阅响应不得暴露原始 WAL 记录格式（{op_tag}）: {resp}");
        }
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.2 生产侧：实例步骤完成（完成回调/审批放行）的业务结果与待发事件
    /// 一次 WAL 事务落盘，内部事件进对外日志并与外部投递共用同一套幂等键。
    #[test]
    fn internal_step_completions_commit_events_transactionally() {
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("event-emit", "inst-i");

        // 完成回调 a：业务结果与内部事件（inst-i-a-1，无前驱）同事务落盘
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-i".into(), step_id: "a".into() },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
        assert_eq!(env.svc.events.len(), 1);
        assert_eq!(env.svc.events.seq_of("inst-i-a-1"), Some(1), "内部事件 ID = 实例-步骤-尝试号");
        let wal_text = std::fs::read_to_string(env.dir.join("factory.state.wal.jsonl")).unwrap();
        assert!(wal_text.contains("WorkflowEventCommit") && wal_text.contains("inst-i-a-1"), "{wal_text}");

        // 完成回调 b：事件因果链指向 a 的事件
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-i".into(), step_id: "b".into() },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
        assert_eq!(env.svc.events.len(), 2);
        let (entries, _) = env.svc.events.pull_after(0, 8, |_: &WorkflowEvent| true);
        assert_eq!(entries[1].event.causal_id.as_deref(), Some("inst-i-a-1"), "因果 ID 指向前驱事件");
        assert_eq!(env.svc.template_instances.get("inst-i").unwrap().nodes["b"].status, TemplateNodeStatus::Completed);

        // 内部事件与外部投递共用幂等键：外部重投同键同摘要 → 回放（replayed 审计）
        let resp = deliver_event(&mut env.svc, 1001, "evt-dup", None, "inst-i", "a", 1, "gate-line");
        assert!(
            matches!(&resp, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("digest-conflict")),
            "外部事件的业务输入与内部完成不一致应按 digest-conflict 拒绝: {resp:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 回归（终审 Important）：合法的尾点 ID（实例 "inst1."、步骤 "a."——is_safe_id
    /// 只禁 ".."，尾单点合法）不得让派生事件 ID 拼出被禁序列，否则该实例的完成
    /// 回调永远被事件校验拒绝、实例无法推进。
    #[test]
    fn step_completion_survives_trailing_dot_ids() {
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeDef};
        let mut env = governed_env("event-dotids");
        let node = |step: &str, preds: &[&str]| TemplateNodeDef {
            step_id: step.into(),
            name: format!("步骤 {step}"),
            required_predecessors: preds.iter().map(|s| s.to_string()).collect(),
            requires_approval: false,
            timeout_ms: None,
            compensation_step: None,
            max_attempts: None,
            role: None,
        };
        let tpl = WorkflowTemplate {
            id: "dot-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![node("a.", &[]), node("b.", &["a."])],
            edges: vec![TemplateEdge { from: "a.".into(), to: "b.".into() }],
        };
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::TemplateRegister(tpl)),
            FactoryResponse::Template(_)
        ));
        assert!(
            matches!(
                env.svc.handle_uds(
                    scoped_caller(1001),
                    FactoryRequest::TemplateInstanceStart {
                        instance_id: "inst1.".into(),
                        template_id: "dot-line".into(),
                        version: "1.0.0".into(),
                    },
                ),
                FactoryResponse::TemplateInstance(_)
            ),
            "尾点实例 ID 合法，创建必须成功"
        );

        // 完成回调必须成功：派生的事件 ID（实例-步骤-尝试号）过自身校验
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst1.".into(), step_id: "a.".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("尾点 ID 的实例必须能完成步骤: {resp:?}") };
        assert_eq!(inst.nodes["a."].status, TemplateNodeStatus::Completed);
        assert_eq!(env.svc.events.len(), 1);
        let derived = internal_event_id("inst1.", "a.", 1);
        assert_eq!(env.svc.events.seq_of(&derived), Some(1), "派生事件 ID: {derived}");
        let (entries, _) = env.svc.events.pull_after(0, 8, |_: &WorkflowEvent| true);
        entries[0].event.validate().unwrap();
        assert!(!env.svc.is_halted());
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 07.3 重启/回执演练、按幂等键补偿、六助手审计还原与保留水位 ——

    /// 07.3 测试用角色步骤节点：role = 绑定的 AI 助手角色（六助手归属）。
    fn role_node(
        step: &str,
        preds: &[&str],
        role: Option<RoleKind>,
        approval: bool,
        timeout_ms: Option<u64>,
    ) -> factory_core::workflow_template::TemplateNodeDef {
        use factory_core::workflow_template::TemplateNodeDef;
        TemplateNodeDef {
            step_id: step.into(),
            name: format!("步骤 {step}"),
            required_predecessors: preds.iter().map(|s| s.to_string()).collect(),
            requires_approval: approval,
            timeout_ms,
            compensation_step: None,
            max_attempts: None,
            role,
        }
    }

    fn register_template(env: &mut GovEnv, tpl: WorkflowTemplate) {
        let resp = env.svc.handle_uds(scoped_caller(1001), FactoryRequest::TemplateRegister(tpl));
        assert!(matches!(resp, FactoryResponse::Template(_)), "{resp:?}");
    }

    fn start_instance(env: &mut GovEnv, instance_id: &str, template_id: &str) {
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceStart {
                instance_id: instance_id.into(),
                template_id: template_id.into(),
                version: "1.0.0".into(),
            },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
    }

    fn confirm_cursor(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        uid: u32,
        subscriber: &str,
        cursor: u64,
    ) -> FactoryResponse {
        svc.handle_uds(
            scoped_caller(uid),
            FactoryRequest::WorkflowEventConfirm { subscriber: subscriber.into(), cursor },
        )
    }

    /// 从规范摘要（业务输入的规范 JSON）还原业务输入、角色标签与预算 token 数：
    /// 业务输入形如 `模板@版本:步骤:执行者:角色标签:预算`（摘要字段 `payload` 内）
    fn role_budget_of(digest: &str) -> (String, String, u64) {
        let v: serde_json::Value = serde_json::from_str(digest).expect("摘要须为业务输入的规范 JSON");
        let payload = v["payload"].as_str().expect("摘要缺 payload 字段").to_string();
        let (role, tokens) = {
            let (rest, tokens) = payload.rsplit_once(':').expect("业务输入缺预算字段");
            let (_, role) = rest.rsplit_once(':').expect("业务输入缺角色字段");
            (role.to_string(), tokens.parse::<u64>().expect("预算字段必须是整数"))
        };
        (payload, role, tokens)
    }

    /// 07.3 演练一（归档：重启重投只产生一项业务成果）：写入后投递前重启。
    /// 业务结果与事件配对落盘 → 进程内重启（WAL 重放）→ outbox 中事件尚未投递 →
    /// 重启后订阅端拉取 → 上游重投 → `replayed`/原结果，只产生一项业务成果；
    /// 原始输入、执行版本、审计与回执全程保留（回到最近已验证的状态再重试）。
    #[test]
    fn drill_restart_after_commit_before_delivery_keeps_one_outcome() {
        use factory_core::event_subscriber::{EventSubscriber, SubscribeOutcome};
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("drill-commit-restart", "inst-d1");

        // 1) 投递（业务结果 + 事件同事务落盘）：投递前无任何订阅者拉取（投递前重启场景）
        let resp = deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-d1", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, .. } = resp else { panic!("{resp:?}") };
        assert_eq!(status, EventDeliveryStatus::Applied);
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        let original = env.svc.events.get(1).unwrap().clone();
        let original_key = original.key();
        let original_receipt = env.svc.events.receipt_of(&original_key).cloned().unwrap();
        let audit_before = std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap();
        assert!(audit_before.contains("\"event:evt-a-1\""), "{audit_before}");

        // 2) 重启（进程内 = WAL 重放）：回到最近已验证的状态；事件在 outbox 尚未投递
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.events.committed(), 1, "outbox 事件随 WAL 重放恢复（尚未投递）");
        assert!(restarted.pending_events.is_empty(), "持留队列是传输层状态，重启清空");
        assert_eq!(restarted.events.get(5), None);
        // 原始输入（摘要）、执行版本（内嵌模板版本 + 尝试号）、审计与回执全程保留
        let resumed_event = restarted.events.get(1).unwrap().clone();
        assert_eq!(resumed_event, original, "原始输入与事件字段原样保留");
        assert_eq!(restarted.events.receipt_of(&original_key), Some(&original_receipt), "回执保留");
        let inst_after = restarted.template_instances.get("inst-d1").unwrap().clone();
        assert_eq!(inst_after.template.version, "1.0.0", "执行版本（实例钉死的模板）保留");
        assert_eq!(inst_after.nodes["a"].attempt, 1);
        assert_eq!(inst_after.nodes["a"].status, TemplateNodeStatus::Completed);
        assert!(
            std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap().starts_with(&audit_before),
            "审计日志保留"
        );

        // 3) 重启后订阅端（进程内模型）拉取 outbox 事件并应用：恰一项业务成果
        let mut remote = EventSubscriber::new();
        let FactoryResponse::EventLog { entries, next_cursor } =
            pull_events(&mut restarted, 1001, 0, 8)
        else {
            panic!()
        };
        assert_eq!(entries.len(), 1, "重启后 outbox 的事件可被订阅端拉到");
        assert_eq!(next_cursor, 1);
        assert_eq!(entries[0].event, original, "拉到的就是原事件（同摘要同因果）");
        assert_eq!(remote.apply(&entries[0]).unwrap(), SubscribeOutcome::Applied { seq: 1 });
        assert_eq!(remote.executions(), 1);

        // 4) 上游按至少一次语义重投：broker 按原幂等键命中 → replayed / 原结果；
        //    订阅端再应用同一事件 → 回放原结果，不重复执行业务动作
        let redelivered =
            deliver_event(&mut restarted, 1001, "evt-a-1-retry", None, "inst-d1", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, released } = redelivered else {
            panic!("{redelivered:?}")
        };
        assert_eq!(status, EventDeliveryStatus::Replayed, "重启后重投按原幂等键回放");
        assert!(released.is_empty());
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        assert_eq!(
            remote.apply(&entries[0]).unwrap(),
            SubscribeOutcome::Replayed { original_event_id: "evt-a-1".into(), seq: 1 }
        );

        // 归档：只产生一项业务成果（两侧各一次）；同幂等键只落一次事件提交
        assert_eq!(restarted.events.committed(), 1, "重投不新增事件条目");
        assert_eq!(remote.executions(), 1, "重投不产生第二项远端业务执行");
        let inst = restarted.template_instances.get("inst-d1").unwrap();
        assert_eq!(
            inst.events.iter().filter(|e| e.step_id == "a" && e.action == "complete").count(),
            1,
            "业务成果仅 1 个（步骤 a 的完成事件只落一次）"
        );
        assert!(restarted
            .audits
            .iter()
            .any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED)));
        let wal_text = std::fs::read_to_string(env.dir.join("factory.state.wal.jsonl")).unwrap();
        assert_eq!(
            wal_text.matches("WorkflowEventCommit").count(),
            1,
            "同幂等键只落一次事件提交"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3 演练二：远端成功后回执丢失 → 重投按**原幂等键**查询命中已处理
    /// （`replayed`）→ 不重复执行远端动作、不重复创建业务成果；补偿动作只做
    /// "补记回执/对账"，不做第二次业务执行。
    #[test]
    fn drill_remote_success_receipt_lost_compensates_by_original_key() {
        use factory_core::event_subscriber::{EventSubscriber, SubscribeOutcome};
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("drill-receipt-lost", "inst-d2");

        // 1) 投递并提交（broker 一项业务成果）
        let resp = deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-d2", "a", 1, "artifact-a-v1");
        assert!(matches!(
            resp,
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));

        // 2) 远端（订阅端模型）拉取并处理成功：业务效果已发生，回执已出
        let mut remote = EventSubscriber::new();
        let FactoryResponse::EventLog { entries, .. } = pull_events(&mut env.svc, 1001, 0, 8) else {
            panic!()
        };
        assert_eq!(entries.len(), 1);
        let entry = entries[0].clone();
        let key = entry.event.key();
        assert_eq!(remote.apply(&entry).unwrap(), SubscribeOutcome::Applied { seq: 1 });
        assert_eq!(remote.executions(), 1);
        assert!(remote.receipt_of(&key).is_some());

        // 3) 回执丢失（远端业务效果仍在；上游不知道已送达 → 重投）
        remote.lose_receipts();
        assert!(remote.receipt_of(&key).is_none(), "回执已丢失");
        assert!(remote.outcome_of(&key).is_some(), "业务成果（已发生效果）仍在");

        // 4) 重投到 broker：按原幂等键查询命中回执 → replayed / 原结果，不重复创建业务成果
        let redelivered =
            deliver_event(&mut env.svc, 1001, "evt-a-1-again", None, "inst-d2", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, instance, released } = redelivered else {
            panic!("{redelivered:?}")
        };
        assert_eq!(status, EventDeliveryStatus::Replayed);
        assert!(released.is_empty());
        assert_eq!(instance.nodes["a"].status, TemplateNodeStatus::Completed);
        assert_eq!(env.svc.events.committed(), 1, "broker 不重复创建业务成果");
        assert_eq!(env.svc.events.receipt_of(&key).unwrap().event_id, "evt-a-1");
        let replayed_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED))
            .expect("重投须留 replayed 审计");
        assert!(replayed_audit.allowed && replayed_audit.reason.contains("原事件 evt-a-1"), "{}", replayed_audit.reason);

        // 5) 远端按原幂等键查询已执行成果 → 命中已处理 → 回放原结果，不重复执行；
        //    补偿动作只补记回执（对账），不做第二次业务执行
        let replayed = remote.apply(&entry).unwrap();
        assert_eq!(
            replayed,
            SubscribeOutcome::Replayed { original_event_id: "evt-a-1".into(), seq: 1 },
            "远端按原幂等键查询命中已处理（replayed）"
        );
        assert_eq!(remote.executions(), 1, "远端动作不重复执行（无第二次业务执行）");
        assert_eq!(remote.replays(), 1);
        let reconciled = remote.receipt_of(&key).expect("补偿动作补记回执（对账台账回填）");
        assert_eq!(
            (reconciled.event_id.as_str(), reconciled.seq),
            ("evt-a-1", 1),
            "补记的是原结果回执（对账），不是一次新执行"
        );

        // 边界：同幂等键异文仍按 digest-conflict 拒绝（远端也不执行）
        let tampered =
            deliver_event(&mut env.svc, 1001, "evt-a-evil", None, "inst-d2", "a", 1, "artifact-a-TAMPERED");
        assert!(
            matches!(&tampered, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("digest-conflict")),
            "{tampered:?}"
        );
        assert_eq!(remote.executions(), 1);
        assert_eq!(env.svc.events.committed(), 1);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3 观测助手单独触发：观测（ai-observe）步骤不随链自动推进，由显式请求
    /// 单独触发；其失败（超时/被拒）不得推进任何审批门禁（复用 07.1 超时语义）。
    #[test]
    fn observe_steps_trigger_separately_and_failures_never_advance_approval() {
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeStatus};
        let mut env = governed_env("observe-trigger");
        // 观测步骤：挂在 start 下游、1ms 超时、允许一次重试（重试后完成验证失败不绕过审批）
        let mut watch = role_node("watch", &["start"], Some(RoleKind::AiObserve), false, Some(1));
        watch.max_attempts = Some(2);
        let tpl = WorkflowTemplate {
            id: "obs-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                role_node("start", &[], None, false, None),
                role_node("review", &["start"], Some(RoleKind::AiDesign), true, None),
                role_node("final", &["review"], None, false, None),
                watch,
            ],
            edges: vec![
                TemplateEdge { from: "start".into(), to: "review".into() },
                TemplateEdge { from: "review".into(), to: "final".into() },
                TemplateEdge { from: "start".into(), to: "watch".into() },
            ],
        };
        register_template(&mut env, tpl);
        start_instance(&mut env, "inst-obs", "obs-line");

        // start 完成：review 就绪，观测步骤即使前驱等齐也不随链自动推进
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-obs".into(), step_id: "start".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["watch"].status, TemplateNodeStatus::Pending, "观测步骤不随链自动推进");

        // 非观测步骤不得用单独触发请求
        let wrong = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeObserve { instance_id: "inst-obs".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&wrong, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("观测类")),
            "{wrong:?}"
        );

        // 审批节点完成工作后进入人工等待（待审门禁）
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-obs".into(), step_id: "review".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval);

        // 显式请求单独触发观测：Running，留 template-observe 审计
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeObserve { instance_id: "inst-obs".into(), step_id: "watch".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["watch"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval, "观测触发不改审批门禁");
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.reason.starts_with("template-observe")));

        // 观测失败（超时）：watch → TimedOut，但任何 AwaitingApproval 节点都不推进
        std::thread::sleep(std::time::Duration::from_millis(5));
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateInstanceTick { instance_id: "inst-obs".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["watch"].status, TemplateNodeStatus::TimedOut, "观测失败（超时）");
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval, "观测失败不得推进审批");
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Pending);
        assert!(inst.completed_at_ms.is_none());

        // 观测结果事件投递失败（本地处理失败）：不得触及审批门禁
        let failed = deliver_event(&mut env.svc, 1001, "evt-watch-1", None, "inst-obs", "watch", 1, "watch-failed");
        assert!(
            matches!(&failed, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("超时")),
            "已超时的观测步骤事件被拒: {failed:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-obs").unwrap().nodes["review"].status, TemplateNodeStatus::AwaitingApproval);

        // 观测重试完成后照常推进自身，但仍不擅自放行审批：final 仍需人工放行
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeRetry { instance_id: "inst-obs".into(), step_id: "watch".into() },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-obs".into(), step_id: "watch".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["watch"].status, TemplateNodeStatus::Completed);
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval);
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Pending, "观测完成不得绕过审批门禁");

        // 独立 QA 放行仍由 can_sign 门禁强制（alice 自签被拒）；carol 放行后门禁才推进
        let self_sign = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-obs".into(), step_id: "review".into() },
        );
        assert!(matches!(&self_sign, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{self_sign:?}");
        let approved = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-obs".into(), step_id: "review".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = approved else { panic!("{approved:?}") };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Completed);
        assert_eq!(inst.nodes["final"].status, TemplateNodeStatus::Running);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3 失败不擅自推进审批（通用化）：事件投递/处理失败的路径（本地失败：
    /// digest-conflict、尝试号错配、引擎拒绝；远端失败：订阅端处理冲突）一律不得
    /// 改变任何 AwaitingApproval 节点状态。
    #[test]
    fn event_and_remote_failures_never_change_awaiting_approval_nodes() {
        use factory_core::event_subscriber::EventSubscriber;
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeStatus};
        let mut env = governed_env("failure-gate");
        let tpl = WorkflowTemplate {
            id: "gate-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                role_node("start", &[], None, false, None),
                role_node("gate", &["start"], Some(RoleKind::AiDesign), true, None),
                role_node("done", &["gate"], None, false, None),
            ],
            edges: vec![
                TemplateEdge { from: "start".into(), to: "gate".into() },
                TemplateEdge { from: "gate".into(), to: "done".into() },
            ],
        };
        register_template(&mut env, tpl);
        start_instance(&mut env, "inst-f", "gate-line");
        for step in ["start", "gate"] {
            let resp = env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-f".into(), step_id: step.into() },
            );
            assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{step}: {resp:?}");
        }
        let before = env.svc.template_instances.get("inst-f").unwrap().clone();
        assert_eq!(before.nodes["gate"].status, TemplateNodeStatus::AwaitingApproval);
        let awaiting = |svc: &FactoryService<MockRuntimeClient, MockExec>| {
            svc.template_instances
                .get("inst-f")
                .unwrap()
                .nodes
                .values()
                .filter(|ni| ni.status == TemplateNodeStatus::AwaitingApproval)
                .map(|ni| ni.step_id.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(awaiting(&env.svc), vec!["gate"]);

        // 本地失败一：digest-conflict（与 start 的内部事件同键异文）
        let conflict =
            deliver_event(&mut env.svc, 1001, "evt-conflict", None, "inst-f", "start", 1, "TAMPERED");
        assert!(
            matches!(&conflict, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("digest-conflict")),
            "{conflict:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-f").unwrap(), &before);
        assert_eq!(awaiting(&env.svc), vec!["gate"]);

        // 本地失败二：事件尝试号与实例当前尝试号错配
        let mismatch = deliver_event(&mut env.svc, 1001, "evt-mismatch", None, "inst-f", "gate", 7, "late");
        assert!(
            matches!(&mismatch, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("尝试号")),
            "{mismatch:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-f").unwrap(), &before);

        // 本地失败三：引擎拒绝——对人工等待中的审批节点投递完成事件（须先人工放行）
        let rejected = deliver_event(&mut env.svc, 1001, "evt-gate-rush", None, "inst-f", "gate", 1, "rushed");
        assert!(
            matches!(&rejected, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("人工等待")),
            "{rejected:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-f").unwrap(), &before, "引擎拒绝不改任何节点状态");
        assert_eq!(awaiting(&env.svc), vec!["gate"]);
        assert_eq!(
            env.svc.events.committed(),
            1,
            "失败路径不提交事件（仅 start 完成产生一条；gate 审批等待未完成不产生事件）"
        );

        // 远端失败：订阅端处理冲突（同原幂等键不同摘要）→ 远端拒绝执行；厂侧状态不变
        let mut remote = EventSubscriber::new();
        let FactoryResponse::EventLog { entries, .. } = pull_events(&mut env.svc, 1001, 0, 8) else {
            panic!()
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event.event_id, "inst-f-start-1");
        assert!(remote.apply(&entries[0]).unwrap() == factory_core::event_subscriber::SubscribeOutcome::Applied { seq: 1 });
        let mut tampered = entries[0].clone();
        tampered.event.digest = format!("{}-remote-conflict", tampered.event.digest);
        let remote_failure = remote.apply(&tampered).unwrap_err();
        assert!(remote_failure.contains("digest-conflict"), "{remote_failure}");
        assert_eq!(remote.executions(), 1, "远端冲突事件不执行");
        // 远端失败后重投原事件（按内部事件的可复算业务输入）：broker 按原幂等键
        // 回放原结果（replayed），失败不推进审批
        let retried = deliver_event(
            &mut env.svc,
            1001,
            "evt-retry",
            None,
            "inst-f",
            "start",
            1,
            "gate-line@1.0.0:start:alice:none:0",
        );
        assert!(
            matches!(retried, FactoryResponse::EventDelivery { status: EventDeliveryStatus::Replayed, .. }),
            "内部事件的原始业务输入命中回放: {retried:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-f").unwrap(), &before);
        assert_eq!(awaiting(&env.svc), vec!["gate"]);

        // 对照：只有人工放行（独立 QA）才推进门禁
        let approved = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-f".into(), step_id: "gate".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = approved else { panic!("{approved:?}") };
        assert_eq!(inst.nodes["gate"].status, TemplateNodeStatus::Completed);
        assert_eq!(inst.nodes["done"].status, TemplateNodeStatus::Running);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// F-1 回归：审批步骤的完成事件只有一个生产者——独立签署（may_sign）放行时刻
    /// 派生的内部事件。外部事件投递到 Running 的审批步骤必须被显式拒绝：否则外部
    /// 摘要先占幂等键（组织+工单+步骤+尝试号），放行时派生的内部事件同键异文，
    /// approve 永久 digest-conflict（EINVAL、实例不落盘、无审计）。审批步骤的工作
    /// 完成走 TemplateNodeComplete 进人工等待，不产生事件。
    #[test]
    fn approval_gate_completion_events_have_a_sole_producer() {
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeStatus};
        let mut env = governed_env("approval-sole-producer");
        let tpl = WorkflowTemplate {
            id: "gate-sole".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                role_node("start", &[], None, false, None),
                role_node("gate", &["start"], Some(RoleKind::AiDesign), true, None),
                role_node("done", &["gate"], None, false, None),
            ],
            edges: vec![
                TemplateEdge { from: "start".into(), to: "gate".into() },
                TemplateEdge { from: "gate".into(), to: "done".into() },
            ],
        };
        register_template(&mut env, tpl);
        start_instance(&mut env, "inst-s", "gate-sole");
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-s".into(), step_id: "start".into() },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
        let before = env.svc.template_instances.get("inst-s").unwrap().clone();
        assert_eq!(before.nodes["gate"].status, TemplateNodeStatus::Running);
        assert_eq!(env.svc.events.committed(), 1, "start 完成产生一条内部事件");

        // 外部事件投递到 Running 的审批步骤：显式拒绝（提及事件与步骤），
        // 状态不变、幂等键不被外部摘要占用
        let rejected =
            deliver_event(&mut env.svc, 1001, "ext-gate-1", None, "inst-s", "gate", 1, "design-artifact-v1");
        assert!(
            matches!(&rejected, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("ext-gate-1") && message.contains("审批")),
            "{rejected:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-s").unwrap(), &before, "拒绝不改任何节点状态");
        assert_eq!(env.svc.events.committed(), 1, "审批步骤的完成键未被外部事件占用");
        // 键未被占用的直接证据：同键同文重投仍走 Fresh 拒绝，而不是 Replay 回放
        let again =
            deliver_event(&mut env.svc, 1001, "ext-gate-1", None, "inst-s", "gate", 1, "design-artifact-v1");
        assert!(
            matches!(&again, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "未占键 → 同键重投仍被拒（非 Replay）: {again:?}"
        );
        assert_eq!(env.svc.template_instances.get("inst-s").unwrap(), &before);

        // 审批步骤的工作完成走 TemplateNodeComplete：进人工等待，不产生完成事件
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-s".into(), step_id: "gate".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["gate"].status, TemplateNodeStatus::AwaitingApproval);
        assert_eq!(env.svc.events.committed(), 1, "人工等待不产生完成事件");

        // 独立 QA 放行：成功且实例与事件同事务落盘（修复前为永久 digest-conflict EINVAL）
        let approved = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-s".into(), step_id: "gate".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = approved else { panic!("{approved:?}") };
        assert_eq!(inst.nodes["gate"].status, TemplateNodeStatus::Completed);
        assert_eq!(inst.nodes["done"].status, TemplateNodeStatus::Running);
        assert_eq!(env.svc.events.committed(), 2, "放行时刻派生唯一一条完成事件");
        let FactoryResponse::EventLog { entries, .. } = pull_events(&mut env.svc, 1001, 0, 8) else {
            panic!()
        };
        assert_eq!(entries.last().unwrap().event.event_id, "inst-s-gate-1", "完成事件是放行派生的内部事件");
        let wal_text = std::fs::read_to_string(env.dir.join("factory.state.wal.jsonl")).unwrap();
        assert!(wal_text.contains("inst-s-gate-1"), "放行派生的事件已同事务落盘: {wal_text}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3 审计还原六助手（场景 1.19）：一次工单从创建到完成，六类角色（需求/
    /// 设计/编码/测试/运维/观测）各自的动作、输入/输出（制品摘要）、预算消耗、
    /// 交接（事件因果链）可从 `audit.jsonl` + 事件日志还原，不需要内存态。
    #[test]
    fn six_assistant_workorder_reconstructs_from_audit_and_events() {
        use factory_core::workflow_event::EventLogEntry;
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeStatus};
        let mut env = governed_env("six-assistants");
        let tpl = WorkflowTemplate {
            id: "six-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                role_node("req", &[], Some(RoleKind::AiReq), false, None),
                role_node("design", &["req"], Some(RoleKind::AiDesign), true, None),
                role_node("code", &["design"], Some(RoleKind::AiCode), false, None),
                role_node("test", &["code"], Some(RoleKind::AiTest), false, None),
                role_node("ops", &["test"], Some(RoleKind::AiOps), true, None),
                role_node("observe", &["ops"], Some(RoleKind::AiObserve), false, None),
            ],
            edges: vec![
                TemplateEdge { from: "req".into(), to: "design".into() },
                TemplateEdge { from: "design".into(), to: "code".into() },
                TemplateEdge { from: "code".into(), to: "test".into() },
                TemplateEdge { from: "test".into(), to: "ops".into() },
                TemplateEdge { from: "ops".into(), to: "observe".into() },
            ],
        };
        register_template(&mut env, tpl);
        start_instance(&mut env, "inst-six", "six-line");

        let complete = |env: &mut GovEnv, step: &str| {
            let resp = env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-six".into(), step_id: step.into() },
            );
            assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{step}: {resp:?}");
        };
        let approve = |env: &mut GovEnv, step: &str| {
            let resp = env.svc.handle_uds(
                scoped_caller(1003),
                FactoryRequest::TemplateNodeApprove { instance_id: "inst-six".into(), step_id: step.into() },
            );
            assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{step}: {resp:?}");
        };

        // 六类角色依次交接：req → design（人工签署）→ code → test → ops（人工签署）→ observe
        complete(&mut env, "req");
        complete(&mut env, "design");
        approve(&mut env, "design");
        complete(&mut env, "code");
        complete(&mut env, "test");
        complete(&mut env, "ops");
        approve(&mut env, "ops");
        // 观测步骤不随链自动推进（前驱 ops 已完成仍 Pending），须显式单独触发
        let inst = env.svc.template_instances.get("inst-six").unwrap().clone();
        assert_eq!(inst.nodes["observe"].status, TemplateNodeStatus::Pending, "观测步骤不随链自动推进");
        let resp = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeObserve { instance_id: "inst-six".into(), step_id: "observe".into() },
        );
        assert!(matches!(resp, FactoryResponse::TemplateInstance(_)), "{resp:?}");
        complete(&mut env, "observe");
        assert!(env.svc.template_instances.get("inst-six").unwrap().completed_at_ms.is_some());

        // 不依赖内存态：重启（WAL 重放）后从头用 audit.jsonl + 事件日志还原
        let mut restarted = restart_governed(&env);
        let FactoryResponse::EventLog { entries, .. } = pull_events(&mut restarted, 1001, 0, 64) else {
            panic!()
        };
        let audit_text = std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap();

        // 还原 1：六类角色的动作、输入/输出（制品摘要）、预算消耗
        let contributions: Vec<EventLogEntry> =
            entries.iter().filter(|e| e.event.workflow_id == "inst-six").cloned().collect();
        let expected = [
            ("req", RoleKind::AiReq, "ai-req"),
            ("design", RoleKind::AiDesign, "ai-design"),
            ("code", RoleKind::AiCode, "ai-code"),
            ("test", RoleKind::AiTest, "ai-test"),
            ("ops", RoleKind::AiOps, "ai-ops"),
            ("observe", RoleKind::AiObserve, "ai-observe"),
        ];
        assert_eq!(contributions.len(), 6, "六类角色各一条贡献事件");
        for (idx, (step, role, label)) in expected.iter().enumerate() {
            let e = &contributions[idx].event;
            assert_eq!(e.step, *step, "第 {idx} 条贡献属步骤 {step}");
            let (payload, role_label, tokens) = role_budget_of(&e.digest);
            assert_eq!(role_label.as_str(), *label, "角色标签按模板节点绑定还原");
            assert_eq!(tokens, profile_for(*role).default_quota.tokens, "{label} 的预算消耗");
            assert_eq!(
                e.digest,
                factory_core::workflow_event::digest_of(
                    &e.organization,
                    &e.space_id,
                    &e.workflow_id,
                    &e.step,
                    e.attempt,
                    &payload
                ),
                "输出摘要可由还原出的输入复算（字节确定）"
            );
            assert_eq!(e.attempt, 1);
            assert_eq!(e.organization, "alpha");
            assert_eq!(e.space_id, "proj-a");
        }
        assert_eq!(
            expected.iter().map(|(_, r, _)| profile_for(*r).default_quota.tokens).collect::<Vec<_>>(),
            vec![20_000, 40_000, 80_000, 40_000, 30_000, 20_000],
            "六助手默认预算"
        );

        // 还原 2：交接——前一角色事件 ID → 后一角色事件 ID 的因果链
        assert_eq!(contributions[0].event.causal_id, None, "首个角色无前驱");
        for pair in contributions.windows(2) {
            assert_eq!(
                pair[1].event.causal_id.as_deref(),
                Some(pair[0].event.event_id.as_str()),
                "交接因果链：{:?} → {:?}",
                pair[0].event.step,
                pair[1].event.step
            );
        }
        // 交接还包括审批签署（design 与 ops 由独立 QA carol 放行）
        let signoffs: Vec<(String, String)> = audit_text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("governance"))
            .filter_map(|v| serde_json::from_value::<GovernanceAudit>(v["record"].clone()).ok())
            .filter(|a| {
                a.allowed
                    && a.action == Action::ApproveDesignGate
                    && a.target.starts_with("instance:inst-six#")
            })
            .map(|a| (a.actor, a.target))
            .collect();
        assert_eq!(
            signoffs,
            vec![
                ("carol".to_string(), "instance:inst-six#design".to_string()),
                ("carol".to_string(), "instance:inst-six#ops".to_string()),
            ],
            "人员签署记录从 audit.jsonl 还原"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3（场景 2.04）：需求变更重开上游 → 设计/构建/上线计划三类下游失效（stale）
    /// → 按依赖序重跑 → 三类审批门禁重新生效（先前签署对变更后版本不再有效，
    /// 需重新 may_sign 审批）→ 全程审计。
    #[test]
    fn requirement_change_stales_downstream_and_rearms_approvals() {
        use factory_core::workflow_template::{TemplateEdge, TemplateNodeStatus, AUDIT_LABEL_REQUIREMENT_CHANGE};
        let mut env = governed_env("requirement-change");
        let tpl = WorkflowTemplate {
            id: "plan-line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                role_node("req", &[], Some(RoleKind::AiReq), false, None),
                role_node("design", &["req"], Some(RoleKind::AiDesign), true, None),
                role_node("build", &["design"], Some(RoleKind::AiCode), true, None),
                role_node("release", &["build"], Some(RoleKind::AiOps), true, None),
            ],
            edges: vec![
                TemplateEdge { from: "req".into(), to: "design".into() },
                TemplateEdge { from: "design".into(), to: "build".into() },
                TemplateEdge { from: "build".into(), to: "release".into() },
            ],
        };
        register_template(&mut env, tpl);
        start_instance(&mut env, "inst-204", "plan-line");

        let op = |env: &mut GovEnv, uid: u32, req: FactoryRequest| env.svc.handle_uds(scoped_caller(uid), req);
        let complete = |env: &mut GovEnv, step: &str| {
            let resp = op(
                env,
                1001,
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-204".into(), step_id: step.into() },
            );
            let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{step}: {resp:?}") };
            inst
        };
        let approve = |env: &mut GovEnv, step: &str| {
            op(
                env,
                1003,
                FactoryRequest::TemplateNodeApprove { instance_id: "inst-204".into(), step_id: step.into() },
            )
        };
        let signoff_count = |env: &GovEnv, target: &str| {
            env.svc.audits.iter().filter(|a| a.allowed && a.action == Action::ApproveDesignGate && a.target == target).count()
        };

        // 首轮：req → design（审批放行）→ build（审批放行）→ release（工作完成待审）
        complete(&mut env, "req");
        let inst = complete(&mut env, "design");
        assert_eq!(inst.nodes["design"].status, TemplateNodeStatus::AwaitingApproval);
        assert!(matches!(approve(&mut env, "design"), FactoryResponse::TemplateInstance(_)));
        let inst = complete(&mut env, "build");
        assert_eq!(inst.nodes["build"].status, TemplateNodeStatus::AwaitingApproval);
        assert!(matches!(approve(&mut env, "build"), FactoryResponse::TemplateInstance(_)));
        let inst = complete(&mut env, "release");
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::AwaitingApproval);
        assert_eq!(signoff_count(&env, "instance:inst-204#design"), 1);
        assert_eq!(signoff_count(&env, "instance:inst-204#build"), 1);
        assert_eq!(signoff_count(&env, "instance:inst-204#release"), 0);

        // 需求变更：重开 req，三类下游（设计/构建/上线计划）全部失效
        let resp = op(
            &mut env,
            1001,
            FactoryRequest::TemplateNodeChange { instance_id: "inst-204".into(), step_id: "req".into() },
        );
        let FactoryResponse::TemplateInstance(inst) = resp else { panic!("{resp:?}") };
        assert_eq!(inst.nodes["req"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["req"].attempt, 2, "变更重开递增尝试号（新幂等键）");
        for step in ["design", "build", "release"] {
            assert_eq!(inst.nodes[step].status, TemplateNodeStatus::Stale, "{step} 须被波及并失效");
        }
        // 待审门禁作废：对失效的 release 放行被拒（先前的工作成果不再有效）
        let stale_approve = op(
            &mut env,
            1003,
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-204".into(), step_id: "release".into() },
        );
        assert!(
            matches!(&stale_approve, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("失效")),
            "{stale_approve:?}"
        );
        assert_eq!(
            env.svc.template_instances.get("inst-204").unwrap().nodes["release"].status,
            TemplateNodeStatus::Stale,
            "失效门禁被拒后状态不变"
        );
        // 全程审计：change 1 条 + stale 3 条，落 daemon 审计流与 audit.jsonl
        let change_audits: Vec<_> = env
            .svc
            .audits
            .iter()
            .filter(|a| a.reason.starts_with(AUDIT_LABEL_REQUIREMENT_CHANGE))
            .collect();
        assert_eq!(change_audits.len(), 4, "{change_audits:?}");
        assert!(
            change_audits.iter().all(|a| a.allowed),
            "变更与失效传播是成功路径审计"
        );
        assert!(std::fs::read_to_string(env.dir.join("audit.jsonl")).unwrap().contains(AUDIT_LABEL_REQUIREMENT_CHANGE));

        // 下游按依赖序重跑：req 完成 → 仅 design 再激活，build/release 仍失效等待
        let _ = complete(&mut env, "req");
        let inst = env.svc.template_instances.get("inst-204").unwrap().clone();
        assert_eq!(inst.nodes["design"].status, TemplateNodeStatus::Running);
        assert_eq!(inst.nodes["design"].attempt, 2);
        assert_eq!(inst.nodes["build"].status, TemplateNodeStatus::Stale);
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::Stale);

        // 设计门禁重新生效：重新完成工作后再次进入人工等待，须重新 may_sign 审批
        let inst = complete(&mut env, "design");
        assert_eq!(inst.nodes["design"].status, TemplateNodeStatus::AwaitingApproval, "设计门禁重新生效");
        assert_eq!(inst.nodes["build"].status, TemplateNodeStatus::Stale, "上游未放行前构建不得重跑");
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::Stale);
        assert!(matches!(approve(&mut env, "design"), FactoryResponse::TemplateInstance(_)));
        assert_eq!(signoff_count(&env, "instance:inst-204#design"), 2, "设计重新审批（旧签署对变更版本无效）");

        // 构建门禁重新生效：按依赖序在设计放行后才重跑，须重新 may_sign 审批
        let inst = complete(&mut env, "build");
        assert_eq!(inst.nodes["build"].status, TemplateNodeStatus::AwaitingApproval, "构建门禁重新生效");
        assert_eq!(inst.nodes["build"].attempt, 2, "构建按依赖序重跑");
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::Stale, "上游未放行前上线计划不得重跑");
        assert!(matches!(approve(&mut env, "build"), FactoryResponse::TemplateInstance(_)));
        assert_eq!(signoff_count(&env, "instance:inst-204#build"), 2, "构建重新审批（旧签署对变更版本无效）");

        // 上线计划门禁重新生效：工作重新完成后进入人工等待，须重新 may_sign 审批
        let inst = complete(&mut env, "release");
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::AwaitingApproval, "上线计划门禁重新生效");
        assert_eq!(inst.nodes["release"].attempt, 2);
        // 失效前对 release 的那次请求只到请求层授权即被引擎拒绝（不是有效签署）；
        // 本轮重新放行由独立 QA 签署，门禁才关闭
        assert_eq!(
            signoff_count(&env, "instance:inst-204#release"),
            1,
            "此前只有一次被引擎拒绝的失效放行请求"
        );
        assert!(matches!(approve(&mut env, "release"), FactoryResponse::TemplateInstance(_)));
        let inst = env.svc.template_instances.get("inst-204").unwrap().clone();
        assert_eq!(inst.nodes["release"].status, TemplateNodeStatus::Completed);
        assert!(inst.completed_at_ms.is_some(), "重跑全部完成后实例收口");
        assert_eq!(signoff_count(&env, "instance:inst-204#release"), 2, "重新签署一次才关闭门禁");

        // 两代事件共存于事件日志：变更后的重跑事件按递增尝试号派生新事件 ID
        // （release 首轮未获审批放行、未完成，故没有 release-1）
        let (entries, _) = env.svc.events.pull_after(0, 16, |_: &WorkflowEvent| true);
        let ids: Vec<&str> = entries.iter().map(|e| e.event.event_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "inst-204-req-1",
                "inst-204-design-1",
                "inst-204-build-1",
                "inst-204-req-2",
                "inst-204-design-2",
                "inst-204-build-2",
                "inst-204-release-2",
            ]
        );
        // 重跑后的 WAL 持久化可重放
        let restarted = restart_governed(&env);
        assert_eq!(restarted.template_instances.get("inst-204").unwrap().nodes["design"].attempt, 2);
        assert_eq!(restarted.events.committed(), 7);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 07.3 事件日志保留水位：水位 = 全部订阅者已确认游标的最小值；水位前的
    /// 已确认事件裁剪（快照瘦身），裁剪后判重仍正确（回执索引保留）且重启后
    /// 水位与裁剪一致；游标只增不减、不得超过最新序号。
    #[test]
    fn watermark_pruning_keeps_dedup_and_survives_restart() {
        use factory_core::workflow_template::TemplateNodeStatus;
        let mut env = event_chain_env("watermark", "inst-w");
        // 提交三条事件：inst-w 的 a、b，再开 inst-q 提交一条
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-a-1", None, "inst-w", "a", 1, "artifact-a-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-b-1", Some("evt-a-1"), "inst-w", "b", 1, "artifact-b-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        start_instance(&mut env, "inst-q", "evt-line");
        assert!(matches!(
            deliver_event(&mut env.svc, 1001, "evt-q-1", None, "inst-q", "a", 1, "artifact-q-v1"),
            FactoryResponse::EventDelivery { status: EventDeliveryStatus::Applied, .. }
        ));
        assert_eq!(env.svc.events.committed(), 3);

        // 慢订阅者确认 1：水位推进到 1，seq 1 从日志裁剪（不再占快照）
        let resp = confirm_cursor(&mut env.svc, 1001, "sub-slow", 1);
        let FactoryResponse::EventRetention { watermark } = resp else { panic!("{resp:?}") };
        assert_eq!(watermark, 1);
        assert_eq!(env.svc.events.watermark(), 1);
        assert_eq!(env.svc.events.len(), 2);
        assert_eq!(env.svc.events.committed(), 3, "已提交总数含已裁剪条目");
        assert!(env.svc.events.get(1).is_none(), "已裁剪的 seq 取不到");

        // 订阅面只拉水位后的条目，序号保持原值（不重排、不重发）
        let FactoryResponse::EventLog { entries, next_cursor } = pull_events(&mut env.svc, 1001, 0, 8) else {
            panic!()
        };
        assert_eq!(entries.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![2, 3]);
        assert_eq!(next_cursor, 3);

        // 裁剪后判重仍正确：已裁剪事件的重投按原幂等键命中回执 → replayed
        let redelivered =
            deliver_event(&mut env.svc, 1001, "evt-a-1-again", None, "inst-w", "a", 1, "artifact-a-v1");
        let FactoryResponse::EventDelivery { status, .. } = redelivered else { panic!("{redelivered:?}") };
        assert_eq!(status, EventDeliveryStatus::Replayed, "裁剪不破坏判重（回执索引保留）");
        assert_eq!(env.svc.events.committed(), 3);

        // 快订阅者确认 3：水位被慢订阅者钉在 1（最小值）
        let FactoryResponse::EventRetention { watermark } = confirm_cursor(&mut env.svc, 1001, "sub-fast", 3) else {
            panic!()
        };
        assert_eq!(watermark, 1, "水位 = 全部订阅者的最小游标");
        assert_eq!(env.svc.events.len(), 2);
        // 非法游标：回退与超最新序号拒绝（不落盘、不停机）
        let regress = confirm_cursor(&mut env.svc, 1001, "sub-fast", 2);
        assert!(
            matches!(&regress, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("只增不减")),
            "{regress:?}"
        );
        let beyond = confirm_cursor(&mut env.svc, 1001, "sub-fast", 99);
        assert!(
            matches!(&beyond, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("超过最新序号")),
            "{beyond:?}"
        );
        assert!(!env.svc.is_halted());
        assert_eq!(env.svc.events.watermark(), 1);

        // 慢订阅者补齐到 3：水位推进到 3，全部已确认事件裁剪
        let FactoryResponse::EventRetention { watermark } = confirm_cursor(&mut env.svc, 1001, "sub-slow", 3) else {
            panic!()
        };
        assert_eq!(watermark, 3);
        assert_eq!(env.svc.events.len(), 0, "快照已裁剪到水位");
        assert_eq!(env.svc.events.committed(), 3);

        // 重启（WAL 重放）：水位与裁剪结果一致，回执索引仍可判重
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.events.watermark(), 3, "保留水位随 WAL 重放恢复");
        assert_eq!(restarted.events.len(), 0, "已确认事件重放后仍裁剪（确定性）");
        assert_eq!(restarted.events.committed(), 3);
        let redelivered =
            deliver_event(&mut restarted, 1001, "evt-b-1-again", Some("evt-a-1"), "inst-w", "b", 1, "artifact-b-v1");
        let FactoryResponse::EventDelivery { status, .. } = redelivered else { panic!("{redelivered:?}") };
        assert_eq!(status, EventDeliveryStatus::Replayed, "重启后裁剪过的旧事件仍按原幂等键判重");

        // 裁剪后的日志继续单调编号：内部事件 seq = 4，且已裁剪的事件仍可被反查/作因果前驱
        let resp = restarted.handle_uds(
            scoped_caller(1001),
            FactoryRequest::TemplateNodeComplete { instance_id: "inst-q".into(), step_id: "b".into() },
        );
        let FactoryResponse::TemplateInstance(instance) = resp else { panic!("{resp:?}") };
        assert_eq!(instance.nodes["b"].status, TemplateNodeStatus::Completed);
        assert!(instance.completed_at_ms.is_some());
        assert_eq!(restarted.events.seq_of("inst-q-b-1"), Some(4), "裁剪后序号继续单调递增");
        assert_eq!(
            restarted.events.last_event_id_of("inst-q").as_deref(),
            Some("inst-q-b-1"),
            "保留的工单因果链索引随新事件续接"
        );
        // 裁剪后的工单因果链仍续接：内部事件因果 ID 指向（已裁剪的）最近事件
        let (entries, _) = restarted.events.pull_after(0, 8, |_: &WorkflowEvent| true);
        assert_eq!(entries.len(), 1);
        assert_eq!((entries[0].seq, entries[0].event.event_id.as_str()), (4, "inst-q-b-1"));
        assert_eq!(entries[0].event.causal_id.as_deref(), Some("evt-q-1"), "已裁剪前驱仍在保留索引中");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn gate_rejections_carry_self_or_foreign_and_other_qa_spellings_fail_closed() {
        let mut env = governed_env("labels");
        scoped_to_gate(&mut env.svc, 1001, "wf-a", &env.ws);

        // 提交人自签被拒 + self-or-foreign 归档标签，不登记会签
        let self_sign = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::WorkflowApproveGate { id: "wf-a".into() },
        );
        assert!(
            matches!(&self_sign, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("独立签署")
                    && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{self_sign:?}"
        );
        let audit = env.svc.audits.last().unwrap();
        assert!(!audit.allowed);
        assert_eq!((audit.actor.as_str(), audit.target.as_str()), ("alice", "gate:wf-a"));
        assert!(audit.reason.contains(AUDIT_LABEL_SELF_OR_FOREIGN), "{}", audit.reason);

        // 非 QA 岗位（dave 是 pm）不能替别人会签
        let foreign = env.svc.handle_uds(
            scoped_caller(1004),
            FactoryRequest::WorkflowApproveGate { id: "wf-a".into() },
        );
        assert!(
            matches!(&foreign, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{foreign:?}"
        );
        assert!(env.svc.countersigns.entries().is_empty(), "被拒的签署不得登记会签");

        // 同名岗位跨项目（bob 是 beta 的 QA）：跨项目读取与审批均被拒并留审计
        let cross_read = env.svc.handle_uds(scoped_caller(1002), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(
            matches!(&cross_read, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("成员拦截")
                    && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{cross_read:?}"
        );
        let audit = env.svc.audits.last().unwrap();
        assert!(!audit.allowed);
        assert_eq!((audit.actor.as_str(), audit.target.as_str()), ("bob", "workflow:wf-a"));
        assert!(audit.reason.contains(AUDIT_LABEL_SELF_OR_FOREIGN), "{}", audit.reason);
        let cross_approve = env.svc.handle_uds(
            scoped_caller(1002),
            FactoryRequest::WorkflowApproveGate { id: "wf-a".into() },
        );
        assert!(
            matches!(&cross_approve, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{cross_approve:?}"
        );
        let audit = env.svc.audits.last().unwrap();
        assert_eq!((audit.actor.as_str(), audit.target.as_str()), ("bob", "gate:wf-a"));
        assert!(audit.reason.contains(AUDIT_LABEL_SELF_OR_FOREIGN), "{}", audit.reason);

        // 非精确 "qa" 拼写（qa-lead）不认定为 QA 岗位：fail-close，且岗位变化撤销旧 qa 岗位
        let renamed: Vec<MemberSpec> = standard_members()
            .into_iter()
            .map(|(o, s, p, post, v, until)| (o, s, p, if p == "carol" { "qa-lead" } else { post }, v, until))
            .collect();
        write_memberships_file(&env.memberships_path, &renamed);
        let spelling = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::WorkflowApproveGate { id: "wf-a".into() },
        );
        assert!(
            matches!(&spelling, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("独立签署")),
            "{spelling:?}"
        );
        assert!(
            revoked_audits(&env.svc).iter().any(|a| a.actor == "carol"),
            "qa→qa-lead 的岗位变化须留 revoked 审计"
        );
        assert!(env.svc.countersigns.entries().is_empty());
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn legacy_workflow_with_empty_author_fails_closed_for_non_admin_gate() {
        let mut env = governed_env("legacy");
        let item = WorkItem {
            id: "wf-legacy".into(),
            space_id: "proj-a".into(),
            title: "legacy".into(),
            description: "存量工单".into(),
            workspace: env.ws.clone(),
            line: "main".into(),
            current_stage: Stage::ArchDesign,
            status: WorkItemStatus::AwaitingApproval { aid: 77, gate_reason: "待审".into() },
            author: String::new(),
            created_at_ms: 0,
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        };
        env.svc.workflows.create(item).unwrap();

        // carol 是 proj-a 在岗 QA，但空提交人的 legacy 工单 may_sign 恒假：非 Admin 一律 fail-close
        let resp = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::WorkflowApproveGate { id: "wf-legacy".into() },
        );
        assert!(
            matches!(&resp, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("独立签署")),
            "{resp:?}"
        );
        let audit = env.svc.audits.last().unwrap();
        assert!(!audit.allowed);
        assert!(audit.reason.contains(AUDIT_LABEL_SELF_OR_FOREIGN));
        assert!(env.svc.countersigns.entries().is_empty());
        assert!(
            matches!(env.svc.workflows.get("wf-legacy").unwrap().status, WorkItemStatus::AwaitingApproval { .. }),
            "被拒的会签不得改动工单状态"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn membership_revocation_denies_next_request_and_revokes_before_restore() {
        let mut env = governed_env("revoke");
        scoped_create(&mut env.svc, 1001, "wf-a", "proj-a", &env.ws);
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() }),
            FactoryResponse::Workflow(_)
        ));

        // 岗位变化（成员关系删除）：下次请求被拒 + revoked 审计 + 撤销水位推进
        let without_alice: Vec<MemberSpec> =
            standard_members().into_iter().filter(|m| m.2 != "alice").collect();
        write_memberships_file(&env.memberships_path, &without_alice);
        let denied = env.svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(
            matches!(&denied, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("成员拦截")
                    && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{denied:?}"
        );
        let audit = revoked_audits(&env.svc)
            .into_iter()
            .find(|a| a.actor == "alice")
            .expect("撤销须留 revoked 审计");
        assert_eq!(audit.target, "membership:alpha:proj-a:qa");
        assert!(audit.reason.contains("岗位变化撤销"), "{}", audit.reason);
        let key = RevocationKey {
            organization: "alpha".into(),
            space: "proj-a".into(),
            principal: "alice".into(),
            post: "qa".into(),
        };
        assert_eq!(env.svc.revocations.revoked_through(&key), 1, "水位推进到被撤记录的策略版本");

        // 恢复备份：同版本（≤ 水位）的成员关系记录不生效（撤销优先），并留 revoked 审计
        write_memberships_file(&env.memberships_path, &standard_members());
        let restored = env.svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(matches!(&restored, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{restored:?}");
        assert!(
            revoked_audits(&env.svc)
                .iter()
                .any(|a| a.actor == "alice" && a.reason.contains("不高于撤销水位")),
            "恢复的低版本记录须留 revoked 审计"
        );
        assert!(
            env.svc.memberships.records().iter().all(|r| r.principal != "alice"),
            "被撤销记录不得生效"
        );

        // 任期提前终止同样是撤销；新策略版本的重新授予则生效（撤销不封死再授权）
        let reworked: Vec<MemberSpec> = standard_members()
            .into_iter()
            .map(|(o, s, p, post, v, until)| match p {
                "dave" => (o, s, p, post, v, Some(1)),
                "alice" => (o, s, p, post, 2, until),
                _ => (o, s, p, post, v, until),
            })
            .collect();
        write_memberships_file(&env.memberships_path, &reworked);
        let dave = env.svc.handle_uds(scoped_caller(1004), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(matches!(&dave, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{dave:?}");
        let dave_key = RevocationKey {
            organization: "alpha".into(),
            space: "proj-a".into(),
            principal: "dave".into(),
            post: "pm".into(),
        };
        assert_eq!(env.svc.revocations.revoked_through(&dave_key), 1, "提前终止任期推进水位");
        assert!(
            matches!(
                env.svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() }),
                FactoryResponse::Workflow(_)
            ),
            "策略版本 2 高于水位 1，重新授予应生效"
        );

        // 撤销水位经 WAL 持久化：重启重放后仍在
        let restarted = restart_governed(&env);
        assert_eq!(restarted.revocations.revoked_through(&key), 1);
        assert_eq!(restarted.revocations.revoked_through(&dave_key), 1);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn restart_replay_filters_backup_restored_memberships_against_the_watermark() {
        let mut env = governed_env("replay");
        scoped_create(&mut env.svc, 1001, "wf-a", "proj-a", &env.ws);
        let without_alice: Vec<MemberSpec> =
            standard_members().into_iter().filter(|m| m.2 != "alice").collect();
        write_memberships_file(&env.memberships_path, &without_alice);
        let denied = env.svc.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(matches!(&denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{denied:?}");

        // 备份把含 alice 的旧成员表恢复回来，再重启（WAL 重放撤销水位 + TOML 重载）
        write_memberships_file(&env.memberships_path, &standard_members());
        let mut restarted = restart_governed(&env);
        assert!(
            restarted.memberships.records().iter().all(|r| r.principal != "alice"),
            "恢复的低版本记录在启动重放时不得生效"
        );
        assert!(
            restarted.audits.iter().any(|a| !a.allowed
                && a.actor == "alice"
                && a.reason.contains(AUDIT_LABEL_REVOKED)
                && a.reason.contains("不高于撤销水位")),
            "启动加载须留 revoked 审计"
        );
        // 重启后同一主体的请求仍被拒
        let after = restarted.handle_uds(scoped_caller(1001), FactoryRequest::WorkflowGet { id: "wf-a".into() });
        assert!(matches!(&after, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{after:?}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn deregistered_identity_sessions_are_rejected_with_revoked_audit() {
        let mut env = governed_env("dereg");
        assert!(
            matches!(env.svc.handle_uds(scoped_caller(1003), FactoryRequest::SpaceList), FactoryResponse::Spaces(_)),
            "注销前 carol 可访问"
        );
        assert!(
            matches!(
                env.svc.handle_http(Some("Bearer carol-token"), FactoryRequest::SpaceList),
                Ok(FactoryResponse::Spaces(_))
            ),
            "注销前令牌可访问"
        );

        // 账号禁用/删除：Actors 表移除 uid 1003 → 原 UDS 身份下次请求被拒 + revoked 审计
        let without_carol: String = GOV_ACTORS_TOML
            .split("[[actor]]")
            .filter(|block| !block.trim().is_empty() && !block.contains("uid = 1003"))
            .map(|block| format!("[[actor]]{block}"))
            .collect();
        std::fs::write(&env.actors_path, without_carol).unwrap();
        let denied = env.svc.handle_uds(scoped_caller(1003), FactoryRequest::SpaceList);
        assert!(
            matches!(&denied, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("未登记的 uid=1003")),
            "{denied:?}"
        );
        assert!(
            revoked_audits(&env.svc)
                .iter()
                .any(|a| a.actor == "carol" && a.target == "actor:carol"),
            "身份源注销须留 revoked 审计"
        );

        // 令牌删除：tokens 表移除 carol-token → 已持有的 Bearer 令牌下次请求被拒 + revoked 审计
        let mut reduced = TokenStore::empty();
        for (token, actor, role) in [
            ("alice-token", "alice", ActorRole::Architect),
            ("bob-token", "bob", ActorRole::Architect),
            ("gina-token", "gina", ActorRole::EndUser),
        ] {
            reduced.insert(token, actor.into(), role).unwrap();
        }
        reduced.save(&env.tokens_path).unwrap();
        assert!(
            env.svc.handle_http(Some("Bearer carol-token"), FactoryRequest::SpaceList).is_err(),
            "已注销令牌必须被拒"
        );
        assert!(
            revoked_audits(&env.svc)
                .iter()
                .any(|a| a.actor == "carol" && a.target.starts_with("token:")),
            "令牌删除须留 revoked 审计"
        );
        // 仍有效的令牌继续可用
        assert!(matches!(
            env.svc.handle_http(Some("Bearer alice-token"), FactoryRequest::SpaceList),
            Ok(FactoryResponse::Spaces(_))
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn unavailable_directories_fail_closed_and_never_renew_expired_terms() {
        let mut env = governed_env("broken");
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() }
            ),
            FactoryResponse::EffectiveQuota(_)
        ));

        // 成员关系表损坏：拒绝放行（不停机、不放宽），错误显式带路径与原因
        std::fs::write(&env.memberships_path, "[[membership]\n").unwrap();
        let broken = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() },
        );
        assert!(
            matches!(&broken, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("成员关系目录不可用")
                    && message.contains("fail-closed")
                    && message.contains("memberships.toml")),
            "{broken:?}"
        );
        assert!(!env.svc.is_halted(), "目录不可用是拒绝放行，不是落盘失败停机");
        // 同一故障对所有调用方一致（Admin 也拒绝放行）
        assert!(matches!(
            env.svc.handle_uds(
                UdsCaller::root(None),
                FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() }
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 可被组写入同样拒绝加载
        write_memberships_file(&env.memberships_path, &standard_members());
        std::fs::set_permissions(&env.memberships_path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() }
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        std::fs::set_permissions(&env.memberships_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // 过期任期不因目录不可用而续期：到期即失效，目录坏了也不放宽
        let expired: Vec<MemberSpec> = standard_members()
            .into_iter()
            .map(|(o, s, p, post, v, until)| if p == "alice" { (o, s, p, post, v, Some(1)) } else { (o, s, p, post, v, until) })
            .collect();
        write_memberships_file(&env.memberships_path, &expired);
        let term_denied = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() },
        );
        assert!(matches!(&term_denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{term_denied:?}");
        std::fs::set_permissions(&env.memberships_path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let still_denied = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::SpaceEffectiveQuota { space_id: "proj-a".into() },
        );
        assert!(matches!(&still_denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM), "{still_denied:?}");
        std::fs::set_permissions(&env.memberships_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // 身份源损坏：UDS 拒绝放行（带路径），恢复后可继续
        std::fs::write(&env.actors_path, "[[actor]\nuid = 1\n").unwrap();
        let actors_broken = env.svc.handle_uds(scoped_caller(1003), FactoryRequest::SpaceList);
        assert!(
            matches!(&actors_broken, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("身份源不可用")
                    && message.contains("fail-closed")
                    && message.contains("actors.toml")),
            "{actors_broken:?}"
        );
        std::fs::write(&env.actors_path, GOV_ACTORS_TOML).unwrap();

        // 令牌源损坏（权限不是 0600）：HTTP 认证 fail-closed 拒绝，恢复后可继续
        std::fs::set_permissions(&env.tokens_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = env
            .svc
            .handle_http(Some("Bearer carol-token"), FactoryRequest::SpaceList)
            .expect_err("令牌源不可用必须拒绝认证");
        assert!(
            err.contains("令牌身份源不可用") && err.contains("fail-closed") && err.contains("tokens.toml"),
            "{err}"
        );
        std::fs::set_permissions(&env.tokens_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            env.svc.handle_http(Some("Bearer carol-token"), FactoryRequest::SpaceList),
            Ok(FactoryResponse::Spaces(_))
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn audit_list_and_efficiency_report_narrow_to_the_visible_domain() {
        let mut env = governed_env("filter");
        let ledger = env.dir.join("ledger.json");
        std::fs::write(&ledger, r#"{"accounts":{},"space_tokens":{"proj-a":100,"proj-b":200,"dept-b":7}}"#).unwrap();
        env.svc.gateway_ledger_path = ledger;

        // 两个组织各一份工单、运行工单与资产
        let _ = scoped_create(&mut env.svc, 0, "wf-a", "proj-a", &env.ws);
        let _ = scoped_create(&mut env.svc, 0, "wf-b", "proj-b", &env.ws);
        for (id, space) in [("t-a", "proj-a"), ("t-b", "proj-b")] {
            assert!(matches!(
                env.svc.handle_uds(
                    UdsCaller::root(None),
                    FactoryRequest::TicketOpen {
                        id: id.into(),
                        space_id: space.into(),
                        reporter: "customer".into(),
                        reporter_party: TicketParty::EndUser,
                        title: "t".into(),
                        detail: "d".into(),
                    }
                ),
                FactoryResponse::Ticket(_)
            ));
        }
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::AssetRegister(scoped_asset("comp-a", "proj-a"))),
            FactoryResponse::Asset(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(scoped_asset("comp-b", "proj-b"))),
            FactoryResponse::Asset(_)
        ));

        // AuditList：Admin 全量；非 Admin 只限自己作为行为人或可见域内对象的条目
        let alice_audits = audits_of(&mut env.svc, scoped_caller(1001));
        assert!(
            alice_audits.iter().any(|a| a.target == "ticket:t-a"),
            "可见域内的对象审计应可见"
        );
        assert!(
            alice_audits
                .iter()
                .all(|a| a.target != "ticket:t-b" && a.target != "workflow:wf-b"),
            "外组织条目不得外泄"
        );
        assert!(
            alice_audits.iter().all(|a| a.actor == "alice" || a.target != "metrics"),
            "解析不出可见域的通用条目只对行为人本人可见"
        );
        let root_audits = audits_of(&mut env.svc, UdsCaller::root(None));
        assert!(root_audits.iter().any(|a| a.target == "ticket:t-b"), "Admin 看到全量");
        let bob_audits = audits_of(&mut env.svc, scoped_caller(1002));
        assert!(bob_audits.iter().any(|a| a.target == "ticket:t-b"));
        assert!(bob_audits.iter().all(|a| a.target != "ticket:t-a"));

        // EfficiencyReport 聚合同步收窄：空间/工单/资产/运行工单/token 账本同一可见域
        let alice_ef = efficiency_of(&mut env.svc, scoped_caller(1001));
        assert_eq!(
            (alice_ef.total_spaces, alice_ef.total_workflows, alice_ef.open_tickets, alice_ef.total_assets),
            (1, 1, 1, 1),
            "{alice_ef:?}"
        );
        assert_eq!(alice_ef.tokens_by_space.len(), 1);
        assert_eq!(alice_ef.tokens_by_space.get("proj-a"), Some(&100));
        let bob_ef = efficiency_of(&mut env.svc, scoped_caller(1002));
        assert_eq!(
            (bob_ef.total_spaces, bob_ef.total_workflows, bob_ef.open_tickets, bob_ef.total_assets),
            (1, 1, 1, 1),
            "{bob_ef:?}"
        );
        assert_eq!(bob_ef.tokens_by_space.get("proj-b"), Some(&200));
        assert!(!bob_ef.tokens_by_space.contains_key("proj-a"), "外组织账本不得进聚合");
        let root_ef = efficiency_of(&mut env.svc, UdsCaller::root(None));
        assert_eq!(
            (root_ef.total_spaces, root_ef.total_workflows, root_ef.open_tickets, root_ef.total_assets),
            (4, 2, 2, 2),
            "{root_ef:?}"
        );
        assert_eq!(root_ef.tokens_by_space.len(), 3);

        // EndUser 的 MetricsRead 可达性保留，但全部读路径按可见域过滤（无成员关系即空集）
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1007), FactoryRequest::SpaceList),
            FactoryResponse::Spaces(v) if v.is_empty()
        ));
        let gina_ef = efficiency_of(&mut env.svc, scoped_caller(1007));
        assert_eq!(
            (gina_ef.total_spaces, gina_ef.total_workflows, gina_ef.open_tickets, gina_ef.total_assets),
            (0, 0, 0, 0)
        );
        assert!(gina_ef.tokens_by_space.is_empty());
        let gina_audits = audits_of(&mut env.svc, scoped_caller(1007));
        assert!(
            gina_audits.iter().all(|a| a.actor == "gina"),
            "无可见域的 EndUser 只看到自己的审计"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    #[test]
    fn ticket_open_keeps_membership_requirement_for_non_admin_callers() {
        let mut env = governed_env("ticketopen");
        let open = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, uid: u32, id: &str, space: &str| {
            svc.handle_uds(
                scoped_caller(uid),
                FactoryRequest::TicketOpen {
                    id: id.into(),
                    space_id: space.into(),
                    reporter: "customer".into(),
                    reporter_party: TicketParty::EndUser,
                    title: "t".into(),
                    detail: "d".into(),
                },
            )
        };

        // 无成员关系的 EndUser（gina）在外部报障路径同样被成员层拒绝并留审计
        let denied = open(&mut env.svc, 1007, "t-g", "proj-a");
        assert!(
            matches!(&denied, FactoryResponse::Err { code, message }
                if *code == abi::EPERM
                    && message.contains("成员拦截")
                    && message.contains(AUDIT_LABEL_SELF_OR_FOREIGN)),
            "{denied:?}"
        );
        let audit = env.svc.audits.last().unwrap();
        assert!(!audit.allowed);
        assert_eq!((audit.actor.as_str(), audit.target.as_str()), ("gina", "space:proj-a"));

        // 成员关系只在本组织生效：frank 可报 beta 的障，报 alpha 的障被拒
        assert!(matches!(open(&mut env.svc, 1006, "t-b", "proj-b"), FactoryResponse::Ticket(_)));
        assert!(matches!(
            open(&mut env.svc, 1006, "t-a", "proj-a"),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 06.1 需求工作台：导入、条目确认与三专家独立报告 ——

    use factory_core::requirements::ReportState;
    use factory_core::requirements::SPECIALIST_ORDER;

    /// 标准导入请求：5 条拆分条目（行/分号/编号前缀边界）+ 对齐的条目元数据（proj-a，alpha）
    fn req_import(set: &str, rev: u64, org: &str, space: &str) -> FactoryRequest {
        FactoryRequest::RequirementImport {
            organization: org.into(),
            space_id: space.into(),
            set_id: set.into(),
            rev,
            source_id: "src-1".into(),
            source_anchor: "p3#7".into(),
            source_text: "1. 支持离线推理；断网冷启成功率不低于 95%\n2. 审计日志留存 180 天\n（3）密钥文件权限 0600\n(4) 禁止明文回显密钥".into(),
            items: vec![
                ItemPlan { acceptance: vec!["支持离线推理".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["断网冷启成功率不低于 95%".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["审计留存 180 天".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 3 },
                ItemPlan { acceptance: vec!["密钥文件权限 0600".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
                ItemPlan { acceptance: vec!["不回显明文密钥".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
            ],
        }
    }

    fn req_submit(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        specialist: ReqSpecialist,
        attempt: u32,
        aid: Aid,
        summary: &str,
        failure: Option<&str>,
    ) -> FactoryResponse {
        svc.handle_uds(
            caller,
            FactoryRequest::RequirementReportSubmit {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                specialist,
                attempt,
                aid,
                summary: summary.into(),
                failure: failure.map(|f| f.to_string()),
            },
        )
    }

    /// 06.1 端到端（3.01/6.05）：导入拆分 + 锚点回指 + 逐条确认 + 重复导入不重建
    /// （状态与审计断言）+ 同键异文冲突 + 新版本两代留存。
    #[test]
    fn requirements_import_split_confirm_and_replay_without_rebuild() {
        let mut env = governed_env("req-import");
        // alice（Architect，alpha/proj-a 可见）导入：拆为 5 条编号条目
        let resp = env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a"));
        let FactoryResponse::Requirement(record) = resp else { panic!("{resp:?}") };
        assert_eq!(record.items.len(), 5);
        assert_eq!(record.items[0].item_id, "req-a-0001");
        for item in &record.items {
            assert_eq!(&record.source_text[item.span.start..item.span.end], item.text, "锚点逐字节回指");
            assert!(item.confirmed.is_none(), "导入后待确认");
        }
        // 三专家槽就位：固定顺序 + profile 默认配额（记录面）
        for (slot, sp) in record.reports.iter().zip(SPECIALIST_ORDER) {
            assert_eq!(slot.specialist, sp);
            assert_eq!(slot.quota, factory_core::compliance::req_specialist_profile(sp).default_quota);
            assert_eq!(slot.next_attempt, 1);
            assert!(matches!(slot.state, ReportState::Pending));
        }

        // 用户逐条确认（3.01）：确认人入档与审计
        let confirmed = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                item_id: "req-a-0002".into(),
            },
        );
        let FactoryResponse::Requirement(after) = confirmed else { panic!("{confirmed:?}") };
        assert_eq!(after.items[1].confirmed.as_ref().unwrap().by, "alice");
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed && a.target == "requirement:alpha@req-a:1#req-a-0002" && a.actor == "alice"));

        // 重复导入同一来源版本：不重建需求——原导入时间不变、确认状态保持、replayed 审计
        let again = env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a"));
        let FactoryResponse::Requirement(replayed) = again else { panic!("{again:?}") };
        assert_eq!(replayed.imported_at_ms, record.imported_at_ms, "回放原结果，不重建");
        assert!(replayed.items[1].confirmed.is_some(), "确认状态保持");
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed
                && a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED)
                && a.target == "requirement:alpha@req-a:1"));

        // 同键异文（原文被改）：冲突拒绝，状态不变
        let mut tampered = req_import("req-a", 1, "alpha", "proj-a");
        if let FactoryRequest::RequirementImport { source_text, .. } = &mut tampered {
            source_text.push_str("\n5. 追加约束");
        } else {
            unreachable!("req_import 构造的是 RequirementImport");
        }
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), tampered),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| !a.allowed && a.reason.starts_with(AUDIT_LABEL_EVENT_DIGEST_CONFLICT)));
        assert_eq!(env.svc.requirements.get("alpha", "req-a", 1).unwrap().items.len(), 5, "冲突不得改状态");

        // 元数据不对齐：EINVAL 不落盘
        let mut misaligned = req_import("req-m", 1, "alpha", "proj-a");
        if let FactoryRequest::RequirementImport { items, .. } = &mut misaligned {
            items.truncate(2);
        }
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), misaligned),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(env.svc.requirements.get("alpha", "req-m", 1).is_none());

        // 新版本导入：旧版本留存（两代可追溯），查询两条都在
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 2, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        let both = match env.svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::RequirementList { set_id: Some("req-a".into()) },
        ) {
            FactoryResponse::Requirements(v) => v,
            other => panic!("{other:?}"),
        };
        assert_eq!(both.len(), 2, "两代共存");
        assert!(both.iter().any(|r| r.rev == 1 && r.items[1].confirmed.is_some()), "旧版本确认状态不丢");
        assert_eq!(both.iter().any(|r| r.rev == 2), true);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.1 三专家报告（3.06）：独立提交、显式失败状态、重投回放、同槽异文冲突、
    /// 驳回后只重做被驳专家（另两份与已确认条目不动）。
    #[test]
    fn requirement_reports_submit_fail_reject_and_redo_only_the_rejected_specialist() {
        let mut env = governed_env("req-reports");
        let FactoryResponse::Requirement(record) =
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")) else {
                panic!("导入应成功")
            };
        // 先确认一条目：驳回重做不得动已确认条目
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1, item_id: "req-a-0001".into(),
            }),
            FactoryResponse::Requirement(_)
        ));

        // 治理专家（独立 aid 11）提交：含服务端推导的确定性检测结果
        let gov = req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Governance, 1, 11, "治理通过", None);
        let FactoryResponse::RequirementReport { status, slot } = gov else { panic!("{gov:?}") };
        assert_eq!(status, RequirementReportStatus::Submitted);
        assert!(matches!(&slot.state, ReportState::Recorded(r) if r.aid == 11 && r.failure.is_none()));

        // 文档专家：显式失败记录（不静默丢弃），失败后尝试号递增
        let doc_fail = req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Doc, 1, 12, "上游超时", Some("模型供给超时"));
        let FactoryResponse::RequirementReport { status, slot } = doc_fail else { panic!("{doc_fail:?}") };
        assert_eq!(status, RequirementReportStatus::Submitted);
        assert!(matches!(&slot.state, ReportState::Recorded(r) if r.failure.as_deref() == Some("模型供给超时")));
        assert_eq!(slot.next_attempt, 2);

        // 规划专家提交
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Planner, 1, 13, "规划完成", None),
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }
        ));

        // 重投同摘要：回放原结果（replayed 审计）
        let replay = req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Doc, 1, 12, "上游超时", Some("模型供给超时"));
        assert!(matches!(
            &replay,
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Replayed, .. }
        ));
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed
                && a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED)
                && a.target == "req-report:alpha@req-a:1:req-doc:1"));

        // 同槽异文：冲突拒绝（digest-conflict 审计）
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Doc, 1, 12, "换了摘要", None),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| !a.allowed
                && a.reason.starts_with(AUDIT_LABEL_EVENT_DIGEST_CONFLICT)
                && a.target == "req-report:alpha@req-a:1:req-doc:1"));

        // 已提交成功后不经驳回直接换尝试号：拒绝
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Planner, 2, 13, "规划v2", None),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 失败后的重做：更高尝试号直接可提（无需驳回）
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Doc, 2, 14, "文档就绪", None),
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }
        ));

        // 驳回治理报告（裁决人 carol，Architect + RejectGate）：仅治理槽重做
        let reject = env.svc.handle_uds(
            scoped_caller(1003),
            FactoryRequest::RequirementReportReject {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                specialist: ReqSpecialist::Governance,
                reason: "检测口径需复核".into(),
            },
        );
        let FactoryResponse::Requirement(after_reject) = reject else { panic!("{reject:?}") };
        let gov_slot = &after_reject.reports[0];
        assert_eq!((gov_slot.next_attempt, gov_slot.rejected.len()), (2, 1));
        assert_eq!(gov_slot.state, ReportState::Pending);
        assert_eq!((gov_slot.rejected[0].adjudicator.as_str(), gov_slot.rejected[0].report.attempt), ("carol", 1));
        // 另两份报告与已确认条目不动
        assert!(matches!(&after_reject.reports[1].state, ReportState::Recorded(r) if r.attempt == 2));
        assert!(matches!(&after_reject.reports[2].state, ReportState::Recorded(r) if r.attempt == 1));
        assert_eq!(after_reject.reports[1].rejected.len() + after_reject.reports[2].rejected.len(), 0);
        assert!(after_reject.items[0].confirmed.is_some(), "已确认条目不动");
        // 驳回审计（裁决人、原因、专家、尝试号）
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed
                && a.actor == "carol"
                && a.reason.starts_with(AUDIT_LABEL_REQ_REPORT_REJECTED)
                && a.target == "req-report:alpha@req-a:1:req-governance"));

        // 引擎里槽已 Pending（等待重做）：重复驳回拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1003), FactoryRequest::RequirementReportReject {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                specialist: ReqSpecialist::Governance, reason: "再驳".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        // 治理槽以尝试号 2 重做成功
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Governance, 2, 15, "治理复审通过", None),
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }
        ));
        let _ = record; // 导入记录与驳回后视图同源
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.1 WAL-first：重启（WAL 重放）后需求集/条目/报告一致；追溯不依赖内存态——
    /// 重启后重复导入仍回放原结果，驳回后的重做仍可用。
    #[test]
    fn requirements_survive_restart_via_wal_replay() {
        let mut env = governed_env("req-restart");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1, item_id: "req-a-0001".into(),
            }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1001), ReqSpecialist::Governance, 1, 11, "治理通过", None),
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1003), FactoryRequest::RequirementReportReject {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                specialist: ReqSpecialist::Governance, reason: "检测口径需复核".into(),
            }),
            FactoryResponse::Requirement(_)
        ));
        let before = env.svc.requirements.clone();

        // 重启：WAL 重放后需求集/条目/报告一致
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.requirements, before, "重启后需求集状态一致");
        // 追溯不依赖内存态：重复导入回放原结果（原导入时间不变）
        let again = restarted.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a"));
        assert!(matches!(&again, FactoryResponse::Requirement(r) if r.imported_at_ms == before
            .get("alpha", "req-a", 1)
            .unwrap()
            .imported_at_ms));
        // 驳回后的重做在重启后仍可用：治理槽尝试号 2 提交成功
        assert!(matches!(
            restarted.handle_uds(
                scoped_caller(1001),
                FactoryRequest::RequirementReportSubmit {
                    organization: "alpha".into(),
                    set_id: "req-a".into(),
                    rev: 1,
                    specialist: ReqSpecialist::Governance,
                    attempt: 2,
                    aid: 15,
                    summary: "治理复审通过".into(),
                    failure: None,
                }
            ),
            FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.1 角色闸门与可见域：EndUser 不得导入/提交报告（RBAC），Developer 不得驳回
    /// （RejectGate）；跨组织导入/确认被成员层拦截并留审计；组织与空间所属组织不
    /// 一致显式 EINVAL；列表按空间可见域过滤。
    #[test]
    fn requirements_enforce_role_gates_and_scope_filtering() {
        let mut env = governed_env("req-gates");
        // EndUser（gina，无成员关系）导入：WorkflowCreate 被 RBAC 拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1007), req_import("req-g", 1, "alpha", "proj-a")),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 跨组织（beta 的 bob）导入 alpha 的空间：成员层拦截并留审计
        let cross = env.svc.handle_uds(scoped_caller(1002), req_import("req-b", 1, "alpha", "proj-a"));
        assert!(
            matches!(&cross, FactoryResponse::Err { code, message } if *code == abi::EPERM && message.contains("成员拦截")),
            "{cross:?}"
        );
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| !a.allowed && a.actor == "bob" && a.target == "requirement:alpha@req-b:1"));
        // 组织与空间所属组织不一致：显式 EINVAL（Admin 也不放过）
        assert!(matches!(
            env.svc.handle_uds(UdsCaller::root(None), req_import("req-m", 1, "beta", "proj-a")),
            FactoryResponse::Err { code, message } if code == abi::EINVAL && message.contains("不一致")
        ));
        // 空间不存在：ESRCH
        assert!(matches!(
            env.svc.handle_uds(UdsCaller::root(None), req_import("req-x", 1, "alpha", "ghost")),
            FactoryResponse::Err { code, .. } if code == abi::ESRCH
        ));

        // alice 导入成功
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        // EndUser 提交报告：WorkflowAdvance 被 RBAC 拒绝
        assert!(matches!(
            req_submit(&mut env.svc, scoped_caller(1007), ReqSpecialist::Doc, 1, 12, "文档", None),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // Developer（erin）驳回：RejectGate 被 RBAC 拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1005), FactoryRequest::RequirementReportReject {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                specialist: ReqSpecialist::Doc, reason: "developer 不得驳回".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // bob（beta）反查 alpha 的需求集做确认：成员层拦截（对象空间不可见）
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1002), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1, item_id: "req-a-0001".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 不存在的需求集：ESRCH
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "nope".into(), rev: 9, item_id: "x".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::ESRCH
        ));

        // 列表过滤：alice（alpha/proj-a 可见）一条；bob（beta）看不到 alpha 的需求集
        let alice_view = match env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementList { set_id: None }) {
            FactoryResponse::Requirements(v) => v,
            other => panic!("{other:?}"),
        };
        assert_eq!(alice_view.len(), 1);
        let bob_view = match env.svc.handle_uds(scoped_caller(1002), FactoryRequest::RequirementList { set_id: None }) {
            FactoryResponse::Requirements(v) => v,
            other => panic!("{other:?}"),
        };
        assert!(bob_view.is_empty(), "外组织的需求集不可见");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 06.2 需求工作台：人工裁决、基线冻结、里程碑排期、可回链草案与版本计划派发 ——

    /// 含一对互斥验收条目（必须/禁止对立 → 治理发现一个冲突对）的导入请求。
    fn conflict_import(set: &str, rev: u64) -> FactoryRequest {
        FactoryRequest::RequirementImport {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: set.into(),
            rev,
            source_id: "src-1".into(),
            source_anchor: "p3#7".into(),
            source_text: "1. 网关审计策略甲\n2. 网关审计策略乙".into(),
            items: vec![
                ItemPlan {
                    acceptance: vec!["网关必须记录审计日志".into()],
                    owner: "erin".into(),
                    iteration: "iter-1".into(),
                    capacity: 2,
                },
                ItemPlan {
                    acceptance: vec!["网关禁止记录审计日志".into()],
                    owner: "dave".into(),
                    iteration: "iter-2".into(),
                    capacity: 3,
                },
            ],
        }
    }

    /// 给指定需求集交齐三份同版报告（尝试号 1）。
    fn submit_all_three(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        set: &str,
    ) {
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let resp = svc.handle_uds(
                caller,
                FactoryRequest::RequirementReportSubmit {
                    organization: "alpha".into(),
                    set_id: set.into(),
                    rev: 1,
                    specialist: *sp,
                    attempt: 1,
                    aid: 10 + idx as Aid,
                    summary: format!("报告-{idx}"),
                    failure: None,
                },
            );
            assert!(
                matches!(&resp, FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }),
                "三份报告必须提交成功: {resp:?}"
            );
        }
    }

    /// 06.2 端到端：裁决→冻结（含 open-conflict 拒绝路径与 three-reports 审计）、
    /// 冻结后只读、角色闸门（Developer 不得冻结、EndUser 不得裁决、外组织成员拦截）。
    #[test]
    fn requirements_adjudicate_freeze_and_become_read_only_end_to_end() {
        let mut env = governed_env("req-adjudicate");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), conflict_import("req-c", 1)),
            FactoryResponse::Requirement(_)
        ));
        submit_all_three(&mut env.svc, scoped_caller(1001), "req-c");

        // 未裁决先冻结：EINVAL + open-conflict 审计（错误含未决数）
        let denied = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementFreeze { organization: "alpha".into(), set_id: "req-c".into(), rev: 1 },
        );
        assert!(
            matches!(&denied, FactoryResponse::Err { code, message } if *code == abi::EINVAL
                && message.contains(AUDIT_LABEL_REQ_OPEN_CONFLICT)
                && message.contains("未裁决冲突 1 对")),
            "{denied:?}"
        );
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| !a.allowed
                && a.actor == "alice"
                && a.target == "requirement:alpha@req-c:1"
                && a.reason.starts_with(AUDIT_LABEL_REQ_OPEN_CONFLICT)));
        assert!(env.svc.requirements.get("alpha", "req-c", 1).unwrap().frozen.is_none());

        // 角色闸门：Developer（erin）不得冻结（ApproveDesignGate）
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1005),
                FactoryRequest::RequirementFreeze { organization: "alpha".into(), set_id: "req-c".into(), rev: 1 },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // EndUser（gina）不得裁决（WorkflowAdvance）
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1007),
                FactoryRequest::RequirementAdjudicate {
                    organization: "alpha".into(),
                    set_id: "req-c".into(),
                    rev: 1,
                    left: "req-c-0001".into(),
                    right: "req-c-0002".into(),
                    outcome: AdjudicationOutcome::KeepLeft,
                    reason: "enduser 不得裁决".into(),
                },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 外组织（beta 的 bob）裁决 alpha 的冲突对：成员层拦截并留审计
        let cross = env.svc.handle_uds(
            scoped_caller(1002),
            FactoryRequest::RequirementAdjudicate {
                organization: "alpha".into(),
                set_id: "req-c".into(),
                rev: 1,
                left: "req-c-0001".into(),
                right: "req-c-0002".into(),
                outcome: AdjudicationOutcome::KeepLeft,
                reason: "跨组织裁决".into(),
            },
        );
        assert!(matches!(&cross, FactoryResponse::Err { code, message } if *code == abi::EPERM && message.contains("成员拦截")), "{cross:?}");

        // alice 裁决（保留甲方）：未决扣减、原文差异入档、审计
        let adjudicated = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementAdjudicate {
                organization: "alpha".into(),
                set_id: "req-c".into(),
                rev: 1,
                left: "req-c-0001".into(),
                right: "req-c-0002".into(),
                outcome: AdjudicationOutcome::KeepLeft,
                reason: "保留甲方（甲方与现行架构一致）".into(),
            },
        );
        let FactoryResponse::Requirement(after_adj) = adjudicated else { panic!("{adjudicated:?}") };
        assert_eq!(after_adj.open_findings().len(), 0, "裁决扣减未决计数");
        let decided = &after_adj.adjudications[0];
        assert_eq!(
            (decided.left.as_str(), decided.right.as_str(), decided.adjudicator.as_str(), decided.outcome),
            ("req-c-0001", "req-c-0002", "alice", AdjudicationOutcome::KeepLeft)
        );
        assert_ne!(decided.left_text, decided.right_text, "原文差异保留");
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed && a.actor == "alice"
                && a.target == "requirement:alpha@req-c:1#req-c-0001|req-c-0002"));

        // 同一对重复裁决：EINVAL
        assert!(matches!(
            env.svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::RequirementAdjudicate {
                    organization: "alpha".into(),
                    set_id: "req-c".into(),
                    rev: 1,
                    left: "req-c-0002".into(),
                    right: "req-c-0001".into(),
                    outcome: AdjudicationOutcome::Merge,
                    reason: "再裁".into(),
                },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 冻结成功：three-reports 审计 + 基线（编号/冻结人/三份快照）
        let frozen = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementFreeze { organization: "alpha".into(), set_id: "req-c".into(), rev: 1 },
        );
        let FactoryResponse::Requirement(after_freeze) = frozen else { panic!("{frozen:?}") };
        let baseline = after_freeze.frozen.as_ref().expect("冻结产生需求基线");
        assert_eq!((baseline.baseline_id.as_str(), baseline.frozen_by.as_str()), ("req-c-b0001", "alice"));
        assert_eq!(baseline.reports.len(), 3);
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed
                && a.reason.starts_with(AUDIT_LABEL_REQ_FROZEN)
                && a.target == "requirement:alpha@req-c:1"));

        // 冻结后只读：确认 / 报告提交 / 驳回 / 裁决 / 重复冻结一律拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1, item_id: "req-c-0001".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementReportSubmit {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                specialist: ReqSpecialist::Doc, attempt: 1, aid: 12,
                summary: "报告-1".into(), failure: None,
            }),
            FactoryResponse::Err { code, message } if code == abi::EINVAL && message.contains("只读")
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1003), FactoryRequest::RequirementReportReject {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                specialist: ReqSpecialist::Doc, reason: "冻结后驳回".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementAdjudicate {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                left: "req-c-0001".into(), right: "req-c-0002".into(),
                outcome: AdjudicationOutcome::Merge, reason: "冻结后裁决".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        // 不存在的需求集：ESRCH
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "nope".into(), rev: 9,
            }),
            FactoryResponse::Err { code, .. } if code == abi::ESRCH
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.2 里程碑排期端到端：容量装包 + 超量回池（显式记录与审计）、迭代/发布基线
    /// 绑定查询、可见域过滤、未冻结拒绝。
    #[test]
    fn milestones_pack_bind_iteration_and_filter_by_scope() {
        let mut env = governed_env("req-milestone");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        // 未交报告先排期：open-conflict（报告缺份）拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-early".into(), iteration: "iter-1".into(),
                release: "rel-2026q1".into(), capacity: 5,
            }),
            FactoryResponse::Err { code, message } if code == abi::EINVAL && message.contains("未冻结")
        ));
        submit_all_three(&mut env.svc, scoped_caller(1001), "req-a");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));

        // 容量 5：条目容量 [2,2,3,1,1] → 装 0001（2）、0002（2）、0004（1，合计 5）；
        // 0003（3）与 0005（1）超量回池（原因 = 容量超限）
        let scheduled = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                milestone_id: "ms-1".into(),
                iteration: "iter-1".into(),
                release: "rel-2026q1".into(),
                capacity: 5,
            },
        );
        let FactoryResponse::MilestoneScheduled { milestone, returned } = scheduled else { panic!("{scheduled:?}") };
        assert_eq!(milestone.item_ids, vec!["req-a-0001", "req-a-0002", "req-a-0004"]);
        assert_eq!(milestone.planned_capacity, 5);
        assert_eq!((milestone.iteration.as_str(), milestone.release.as_str(), milestone.baseline_id.as_str()),
            ("iter-1", "rel-2026q1", "req-a-b0001"));
        assert_eq!(returned.iter().map(|p| (p.item_id.as_str(), p.reason.as_str())).collect::<Vec<_>>(),
            vec![("req-a-0003", POOL_REASON_CAPACITY), ("req-a-0005", POOL_REASON_CAPACITY)]);
        assert_eq!(env.svc.plans.pool.len(), 2, "回池记录持久在册");
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed && a.target == "milestone:ms-1" && a.reason.contains(POOL_REASON_CAPACITY)));

        // 绑定面查询：alice（alpha/proj-a 可见）看到里程碑；bob（beta）看不到
        let alice_view = match env.svc.handle_uds(scoped_caller(1001), FactoryRequest::MilestoneList { set_id: None }) {
            FactoryResponse::Milestones(v) => v,
            other => panic!("{other:?}"),
        };
        assert_eq!(alice_view.len(), 1);
        assert_eq!(alice_view[0].item_ids, vec!["req-a-0001", "req-a-0002", "req-a-0004"]);
        let bob_view = match env.svc.handle_uds(scoped_caller(1002), FactoryRequest::MilestoneList { set_id: None }) {
            FactoryResponse::Milestones(v) => v,
            other => panic!("{other:?}"),
        };
        assert!(bob_view.is_empty(), "外组织的里程碑不可见");

        // 角色闸门：EndUser 排期（WorkflowCreate）被拒
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1007), FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-g".into(), iteration: "iter-1".into(), release: "rel".into(), capacity: 5,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 重复里程碑 ID：EINVAL；不存在的里程碑引用（版本计划侧）在 scope 层 ESRCH
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-1".into(), iteration: "iter-2".into(), release: "rel-2".into(), capacity: 9,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-ghost".into(), plan_id: "vp-x".into(),
                role: "dev".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Err { code, .. } if code == abi::ESRCH
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.2 可回链草案端到端：生成（回链 + 确定性）→ 签发缺项拒绝（显式列出缺项
    /// 条目 ID + 审计）→ 全段签发 → 重复签发拒绝。
    #[test]
    fn drafts_rebuild_link_back_and_block_issuance_on_missing_sections() {
        let mut env = governed_env("req-draft");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        // 未冻结：生成拒绝
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftGenerate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        submit_all_three(&mut env.svc, scoped_caller(1001), "req-a");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));

        // 生成：每段携带来源条目 ID（回链），正文逐段可回指
        let generated = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementDraftGenerate { organization: "alpha".into(), set_id: "req-a".into(), rev: 1 },
        );
        let FactoryResponse::Draft(draft) = generated else { panic!("{generated:?}") };
        assert_eq!(draft.sections.len(), 5);
        assert_eq!(draft.sections[0].item_id, "req-a-0001");
        for section in &draft.sections {
            assert!(draft.body.contains(&format!("## {}（第 {} 条）", section.item_id, section.ordinal)));
        }
        assert!(draft.issued.is_none());

        // 缺项签发：漏掉 0004 → EINVAL，错误显式列出缺项条目 ID，审计 allowed=false
        let missing = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                sections: draft.sections[..4].to_vec(),
            },
        );
        assert!(
            matches!(&missing, FactoryResponse::Err { code, message } if *code == abi::EINVAL
                && message.contains("缺项阻止签发")
                && message.contains("req-a-0005")),
            "{missing:?}"
        );
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| !a.allowed && a.target == "req-draft:alpha@req-a:1" && a.reason.contains("缺项阻止签发")));
        assert!(env.svc.plans.drafts.get(&PlanStore::draft_key("alpha", "req-a", 1)).unwrap().issued.is_none(), "拒绝不得落签发态");

        // 回链不可核：段文本被改 → EINVAL
        let mut tampered = draft.sections.clone();
        tampered[0].text.push_str("（改动）");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1, sections: tampered,
            }),
            FactoryResponse::Err { code, message } if code == abi::EINVAL && message.contains("回链不可核")
        ));

        // 角色闸门：Developer（erin）不得签发（ApproveDesignGate）
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1005), FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                sections: draft.sections.clone(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));

        // 全段签发：成功（签发人入档 + 审计）
        let issued = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                sections: draft.sections.clone(),
            },
        );
        let FactoryResponse::Draft(signed) = issued else { panic!("{issued:?}") };
        assert_eq!(signed.issued.as_ref().map(|i| i.by.as_str()), Some("alice"));
        assert_eq!(signed.sections, draft.sections, "签发内容与基线重建一致");
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed && a.target == "req-draft:alpha@req-a:1" && a.reason.contains("签发")));

        // 重复签发 / 已签发后重建覆盖：EINVAL
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                sections: draft.sections.clone(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftGenerate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.2 版本计划端到端（3.04/6.03）：两组并行派发、故障重排保留人工锁定项、
    /// 阻塞回计划表（显式状态与记录）。
    #[test]
    fn version_plans_dispatch_two_groups_rearrange_and_block_end_to_end() {
        let mut env = governed_env("req-dispatch");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), req_import("req-a", 1, "alpha", "proj-a")),
            FactoryResponse::Requirement(_)
        ));
        submit_all_three(&mut env.svc, scoped_caller(1001), "req-a");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-1".into(), iteration: "iter-1".into(),
                release: "rel-2026q1".into(), capacity: 5,
            }),
            FactoryResponse::MilestoneScheduled { .. }
        ));

        // 版本计划：成员 [0001(2), 0002(2), 0004(1)]，两组容量 [3,4] →
        // 0001→组 1、0002→组 0、0004→组 1（按剩余容量择组，确定性）
        let planned = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                milestone_id: "ms-1".into(),
                plan_id: "vp-1".into(),
                role: "ai-code".into(),
                group_capacity: [3, 4],
            },
        );
        let FactoryResponse::Plan(plan) = planned else { panic!("{planned:?}") };
        fn groups_of(p: &VersionPlan) -> Vec<(&str, u8, &str)> {
            p.entries.iter().map(|e| (e.item_id.as_str(), e.group, e.owner.as_str())).collect()
        }
        assert_eq!(groups_of(&plan), vec![("req-a-0001", 1, "erin"), ("req-a-0002", 0, "erin"), ("req-a-0004", 1, "dave")]);
        assert!(plan.entries.iter().all(|e| e.role == "ai-code"));

        // 锁定 0004（组 1）：显式设置
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                plan_id: "vp-1".into(), item_id: "req-a-0004".into(),
                action: DispatchAction::Lock(true),
            }),
            FactoryResponse::Plan(_)
        ));

        // 0001 故障：重排按剩余容量/顺序——锁定项 0004 不动（仍组 1），
        // 0001→组 0、0002→组 1；故障历史显式记录
        let failed = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                plan_id: "vp-1".into(),
                item_id: "req-a-0001".into(),
                action: DispatchAction::Fail { reason: "构建环境失联".into() },
            },
        );
        let FactoryResponse::Plan(rearranged) = failed else { panic!("{failed:?}") };
        assert_eq!(groups_of(&rearranged), vec![("req-a-0001", 0, "erin"), ("req-a-0002", 1, "erin"), ("req-a-0004", 1, "dave")]);
        assert!(rearranged.entries[2].locked, "人工锁定项保留");
        assert_eq!(rearranged.entries[0].failures.len(), 1);
        assert_eq!(rearranged.entries[0].failures[0].reason, "构建环境失联");
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.target == "plan:vp-1#req-a-0001" && a.reason.contains("故障重排")));

        // 阻塞 0002：回计划表（显式状态与记录）；重复阻塞 EINVAL
        let blocked = env.svc.handle_uds(
            scoped_caller(1001),
            FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(),
                set_id: "req-a".into(),
                rev: 1,
                plan_id: "vp-1".into(),
                item_id: "req-a-0002".into(),
                action: DispatchAction::Block { reason: "上游接口未定".into() },
            },
        );
        let FactoryResponse::Plan(after_block) = blocked else { panic!("{blocked:?}") };
        assert_eq!(after_block.entries[1].blocked.as_ref().map(|b| b.reason.as_str()), Some("上游接口未定"));
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.target == "plan:vp-1#req-a-0002" && a.reason.contains("阻塞回计划表")));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                plan_id: "vp-1".into(), item_id: "req-a-0002".into(),
                action: DispatchAction::Block { reason: "再阻塞".into() },
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 角色闸门：EndUser 派发更新（WorkflowAdvance）与版本计划（WorkflowCreate）被拒
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1007), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                plan_id: "vp-1".into(), item_id: "req-a-0001".into(),
                action: DispatchAction::Lock(false),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1007), FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                milestone_id: "ms-1".into(), plan_id: "vp-2".into(),
                role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 不存在的计划：scope 层 ESRCH
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-a".into(), rev: 1,
                plan_id: "vp-ghost".into(), item_id: "req-a-0001".into(),
                action: DispatchAction::Lock(false),
            }),
            FactoryResponse::Err { code, .. } if code == abi::ESRCH
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.2 WAL-first：裁决→冻结→排期→草案→签发→派发（锁定/故障/阻塞）整链重启
    /// （WAL 重放）后一致。
    #[test]
    fn requirement_planning_survives_restart_via_wal_replay() {
        let mut env = governed_env("req-plan-restart");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), conflict_import("req-c", 1)),
            FactoryResponse::Requirement(_)
        ));
        submit_all_three(&mut env.svc, scoped_caller(1001), "req-c");
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementAdjudicate {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                left: "req-c-0001".into(), right: "req-c-0002".into(),
                outcome: AdjudicationOutcome::KeepLeft, reason: "保留甲方".into(),
            }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                milestone_id: "ms-1".into(), iteration: "iter-1".into(),
                release: "rel-2026q1".into(), capacity: 5,
            }),
            FactoryResponse::MilestoneScheduled { .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftGenerate {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
            }),
            FactoryResponse::Draft(_)
        ));
        let sections = env
            .svc
            .plans
            .drafts
            .get(&PlanStore::draft_key("alpha", "req-c", 1))
            .unwrap()
            .sections
            .clone();
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1, sections,
            }),
            FactoryResponse::Draft(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                milestone_id: "ms-1".into(), plan_id: "vp-1".into(),
                role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Plan(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                plan_id: "vp-1".into(), item_id: "req-c-0001".into(),
                action: DispatchAction::Lock(true),
            }),
            FactoryResponse::Plan(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(scoped_caller(1001), FactoryRequest::RequirementDispatchUpdate {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1,
                plan_id: "vp-1".into(), item_id: "req-c-0002".into(),
                action: DispatchAction::Block { reason: "上游接口未定".into() },
            }),
            FactoryResponse::Plan(_)
        ));
        let (req_before, plans_before) = (env.svc.requirements.clone(), env.svc.plans.clone());

        // 重启：WAL 重放后需求域与规划域一致
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.requirements, req_before, "重启后需求域一致");
        assert_eq!(restarted.plans, plans_before, "重启后规划域一致");
        // 冻结只读在重启后仍生效：确认被拒
        assert!(matches!(
            restarted.handle_uds(scoped_caller(1001), FactoryRequest::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-c".into(), rev: 1, item_id: "req-c-0001".into(),
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        let _ = std::fs::remove_dir_all(&env.dir);
    }
    // —— 06.3 变更影响域：条目 diff + 影响闭包分组/遗漏/影响未知、确认失效、revised 闭环、外部更新去重与按来源定位 ——

    fn v2_plans() -> Vec<ItemPlan> {
        vec![
            ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
            ItemPlan { acceptance: vec!["审计留存 365 天可验证".into()], owner: "erin".into(), iteration: "iter-2".into(), capacity: 4 },
            ItemPlan { acceptance: vec!["权限可验证".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
        ]
    }

    /// 06.3 无冲突需求集导入请求（三条目，验收互不重复/冲突，可直接冻结）。
    fn clean_import(set: &str, rev: u64, source: &str, changed: bool) -> FactoryRequest {
        let (text, items) = if changed {
            (
                "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600",
                v2_plans(),
            )
        } else {
            (
                "1. 支持离线推理\n2. 审计日志留存 180 天\n3. 密钥文件权限 0600",
                vec![
                    ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                    ItemPlan { acceptance: vec!["审计留存可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 3 },
                    ItemPlan { acceptance: vec!["权限可验证".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
                ],
            )
        };
        FactoryRequest::RequirementImport {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: set.into(),
            rev,
            source_id: source.into(),
            source_anchor: format!("p{rev}#1"),
            source_text: text.into(),
            items,
        }
    }

    /// 给指定需求集版本交齐三份同版报告（尝试号 1）。
    fn submit_reports_rev(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        set: &str,
        rev: u64,
    ) {
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let resp = svc.handle_uds(
                caller,
                FactoryRequest::RequirementReportSubmit {
                    organization: "alpha".into(),
                    set_id: set.into(),
                    rev,
                    specialist: *sp,
                    attempt: 1,
                    aid: 40 + idx as Aid,
                    summary: format!("报告-{rev}-{idx}"),
                    failure: None,
                },
            );
            assert!(
                matches!(&resp, FactoryResponse::RequirementReport { status: RequirementReportStatus::Submitted, .. }),
                "三份报告必须提交成功: {resp:?}"
            );
        }
    }

    /// 06.3 端到端（3.05 + 归档 revised）：导入 v1 → 冻结 → 已批准下游（排期/草案签发/版本计划）
    /// → 导入 v2 → 变更分析（diff + 分组 + 遗漏）→ 确认（批准失效 + 审计）→ 失效闸门拒绝
    /// 旧版 → 重新评审（三报告 + 冻结）→ `revised` 闭环 → 新版重新签署下游 → 两代留存可查
    /// → 重启（WAL 重放）一致。
    #[test]
    fn requirement_change_closure_invalidation_revision_and_restart_end_to_end() {
        let mut env = governed_env("req-change-e2e");
        let alice = scoped_caller(1001);
        let carol = scoped_caller(1003);
        let set = "req-v";

        // v1 导入 → 三报告 → 冻结 → 排期 → 草案生成并签发 → 版本计划（全部已批准下游）
        assert!(matches!(env.svc.handle_uds(alice, clean_import(set, 1, "src-1", false)), FactoryResponse::Requirement(_)));
        submit_reports_rev(&mut env.svc, alice, set, 1);
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementFreeze { organization: "alpha".into(), set_id: set.into(), rev: 1 }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-1".into(), iteration: "iter-1".into(), release: "rel-1".into(), capacity: 9,
            }),
            FactoryResponse::MilestoneScheduled { .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftGenerate { organization: "alpha".into(), set_id: set.into(), rev: 1 }),
            FactoryResponse::Draft(_)
        ));
        let sections = env.svc.plans.drafts.get(&PlanStore::draft_key("alpha", set, 1)).unwrap().sections.clone();
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftIssue { organization: "alpha".into(), set_id: set.into(), rev: 1, sections: sections.clone() }),
            FactoryResponse::Draft(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-1".into(), plan_id: "vp-1".into(), role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Plan(_)
        ));

        // v2 导入（改第 2 条：文本/验收/迭代/容量）
        assert!(matches!(env.svc.handle_uds(alice, clean_import(set, 2, "src-1", true)), FactoryResponse::Requirement(_)));

        // 变更分析：diff 只含第 2 条；闭包分组（文档/发布/工单）；遗漏标缺失测试实体
        let analyzed = match env.svc.handle_uds(
            alice,
            FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 },
        ) {
            FactoryResponse::RequirementChange(rec) => rec,
            other => panic!("预期变更记录，得到 {other:?}"),
        };
        assert_eq!(analyzed.prev_rev, 1);
        assert_eq!(analyzed.changes.len(), 1, "未变化条目不得进变更集: {:?}", analyzed.changes);
        assert_eq!(analyzed.changes[0].item_id, "req-v-0002");
        assert!(matches!(analyzed.changes[0].kind, ChangeKind::Modified { .. }));
        assert_eq!(analyzed.impact.by_group["document"], vec!["req-v-draft-0001".to_string()]);
        assert_eq!(
            analyzed.impact.by_group["release"],
            vec!["ms-1".to_string(), "req-v-b0001".to_string(), "vp-1".to_string()],
            "发布组含发布基线、里程碑与版本计划"
        );
        assert_eq!(
            analyzed.impact.by_group["ticket"],
            vec!["vp-1.0001".to_string(), "vp-1.0002".to_string(), "vp-1.0003".to_string()]
        );
        assert!(analyzed.impact.by_group["test"].is_empty());
        assert_eq!(analyzed.impact.omissions.len(), 1, "遗漏未标: {:?}", analyzed.impact.omissions);
        assert_eq!(
            (analyzed.impact.omissions[0].item_id.as_str(), analyzed.impact.omissions[0].missing_kind.as_str()),
            ("req-v-0002", "test")
        );
        assert!(!analyzed.impact.truncated && analyzed.impact.unknown.is_empty());
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_REQ_CHANGE_ANALYZED)));

        // 同键重分析：回放原结果，不重复计算（replayed 审计）
        let replayed = match env.svc.handle_uds(
            alice,
            FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 },
        ) {
            FactoryResponse::RequirementChange(rec) => rec,
            other => panic!("预期变更记录（回放），得到 {other:?}"),
        };
        assert_eq!(replayed, analyzed);
        assert!(env
            .svc
            .audits
            .iter()
            .any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED) && a.reason.contains("req-v")));

        // 确认（接受变更）：上一版基线与已签发草案的批准态显式失效
        let confirmed = match env.svc.handle_uds(
            carol,
            FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 },
        ) {
            FactoryResponse::RequirementChange(rec) => rec,
            other => panic!("预期变更记录，得到 {other:?}"),
        };
        let ChangeState::Confirmed { by, invalidated, .. } = &confirmed.state else {
            panic!("确认后应处于 Confirmed: {:?}", confirmed.state)
        };
        assert_eq!(by, "carol");
        assert_eq!(
            invalidated.iter().map(|i| (i.kind.as_str(), i.id.as_str())).collect::<Vec<_>>(),
            vec![("baseline", "req-v-b0001"), ("draft", "alpha@req-v:1")]
        );
        let prev = env.svc.requirements.get("alpha", set, 1).unwrap();
        let inv = prev.frozen.as_ref().unwrap().invalidated.as_ref().unwrap();
        assert_eq!((inv.by.as_str(), inv.change_key.as_str()), ("carol", "alpha@req-v:2"));
        assert!(env.svc.plans.drafts.get(&PlanStore::draft_key("alpha", set, 1)).unwrap().invalidated.is_some());
        // 批准失效入审计（逐对象 approval-invalidated）
        let inval_audits: Vec<_> = env
            .svc
            .audits
            .iter()
            .filter(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_REQ_APPROVAL_INVALIDATED))
            .collect();
        assert_eq!(inval_audits.len(), 2, "{inval_audits:?}");
        assert!(inval_audits.iter().any(|a| a.target == "requirement:alpha@req-v:1" && a.reason.contains("req-v-b0001")));
        assert!(inval_audits.iter().any(|a| a.target == "req-draft:alpha@req-v:1" && a.reason.contains("alpha@req-v:1")));

        // 重复确认：拒绝
        assert!(matches!(
            env.svc.handle_uds(carol, FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 失效后的批准消费闸门：旧版排期/草案生成/签发/版本计划一律拒绝（重新评审走新版本）
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-x".into(), iteration: "iter-2".into(), release: "rel-x".into(), capacity: 9,
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftGenerate { organization: "alpha".into(), set_id: set.into(), rev: 1 }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftIssue { organization: "alpha".into(), set_id: set.into(), rev: 1, sections: sections.clone() }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-1".into(), plan_id: "vp-x".into(), role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 重新评审（复用 06.2 闸门）：新版三报告 → 冻结 → 闭环 revised（归档标签 revised）
        submit_reports_rev(&mut env.svc, alice, set, 2);
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementFreeze { organization: "alpha".into(), set_id: set.into(), rev: 2 }),
            FactoryResponse::Requirement(_)
        ));
        let closed = env.svc.changes.get("alpha", set, 2).unwrap().clone();
        assert!(matches!(closed.state, ChangeState::Revised { .. }), "新版冻结后应闭环 revised: {:?}", closed.state);
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_REQ_REVISED)));
        // 两代基线共存：旧版失效留痕、新版有效
        assert!(env.svc.requirements.get("alpha", set, 1).unwrap().frozen.as_ref().unwrap().invalidated.is_some());
        assert!(env.svc.requirements.get("alpha", set, 2).unwrap().frozen.as_ref().unwrap().invalidated.is_none());

        // 新版本重新签署下游：草案生成+签发、排期、版本计划全部放行
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftGenerate { organization: "alpha".into(), set_id: set.into(), rev: 2 }),
            FactoryResponse::Draft(_)
        ));
        let sections2 = env.svc.plans.drafts.get(&PlanStore::draft_key("alpha", set, 2)).unwrap().sections.clone();
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftIssue { organization: "alpha".into(), set_id: set.into(), rev: 2, sections: sections2 }),
            FactoryResponse::Draft(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: set.into(), rev: 2,
                milestone_id: "ms-2".into(), iteration: "iter-1".into(), release: "rel-2".into(), capacity: 9,
            }),
            FactoryResponse::MilestoneScheduled { .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: set.into(), rev: 2,
                milestone_id: "ms-2".into(), plan_id: "vp-2".into(), role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Plan(_)
        ));

        // 重启（WAL 重放）：需求域、规划域、变更域一致；分析回放同记录；两代留存可查
        let (req_before, plans_before, changes_before) =
            (env.svc.requirements.clone(), env.svc.plans.clone(), env.svc.changes.clone());
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.requirements, req_before, "重启后需求域一致（含失效留痕）");
        assert_eq!(restarted.plans, plans_before, "重启后规划域一致（含草案失效留痕）");
        assert_eq!(restarted.changes, changes_before, "重启后变更域一致（含 revised 闭环）");
        match restarted.handle_uds(
            alice,
            FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 },
        ) {
            FactoryResponse::RequirementChange(rec) => assert_eq!(rec, closed),
            other => panic!("重启后重分析应收敛到在档记录，得到 {other:?}"),
        }
        match restarted.handle_uds(alice, FactoryRequest::RequirementList { set_id: Some(set.into()) }) {
            FactoryResponse::Requirements(sets) => assert_eq!(sets.len(), 2, "两代需求集留存可查"),
            other => panic!("预期 Requirements，得到 {other:?}"),
        }
        match restarted.handle_uds(alice, FactoryRequest::RequirementChangeList { set_id: Some(set.into()) }) {
            FactoryResponse::RequirementChanges(list) => assert_eq!(list, vec![closed]),
            other => panic!("预期 RequirementChanges，得到 {other:?}"),
        }
        assert!(restarted.plans.drafts.contains_key(&PlanStore::draft_key("alpha", set, 1)));
        assert!(restarted.plans.drafts.contains_key(&PlanStore::draft_key("alpha", set, 2)));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 06.3 外部更新去重（9.06）：按（来源 ID × 修订号）独立幂等键——重复投递只分析一次、
    /// 同键异文冲突拒绝、同 rev 拒换源、不存在的低版本回退拒绝（共享 rev 单调）；
    /// 按来源定位查询受成员可见域过滤；新变体角色闸门。
    #[test]
    fn requirement_external_update_dedupes_by_source_and_rev_and_source_query_is_scoped() {
        let mut env = governed_env("req-change-ext");
        let alice = scoped_caller(1001);
        let set = "req-ext";

        // 内部导入 rev 1（来源 src-1）
        assert!(matches!(env.svc.handle_uds(alice, clean_import(set, 1, "src-1", false)), FactoryResponse::Requirement(_)));

        // 外部更新 rev 2（来源 pm-ext）：新修订导入 + 自动触发变更分析
        let ext2 = FactoryRequest::RequirementExternalUpdate {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: set.into(),
            source_id: "pm-ext".into(),
            rev: 2,
            source_anchor: "p2#1".into(),
            source_text: "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600".into(),
            items: v2_plans(),
            max_depth: 0,
        };
        let first = match env.svc.handle_uds(alice, ext2.clone()) {
            FactoryResponse::RequirementExternalUpdate(d) => d,
            other => panic!("预期外部更新回执，得到 {other:?}"),
        };
        assert_eq!(first.status, ExternalDeliveryStatus::Applied);
        assert!(first.analysis.is_some(), "新修订必须自动触发变更分析");
        assert_eq!(first.analysis.unwrap().changes.len(), 1);
        assert!(env.svc.requirements.get("alpha", set, 2).is_some());
        assert_eq!(env.svc.changes.changes.len(), 1);
        assert!(env.svc.audits.iter().any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_REQ_CHANGE_ANALYZED)));

        // 同 (来源, 修订) 同摘要重复投递：幂等回放（replayed 审计），不重复导入、不重复触发变更分析
        let audits_before = env.svc.audits.len();
        let second = match env.svc.handle_uds(alice, ext2.clone()) {
            FactoryResponse::RequirementExternalUpdate(d) => d,
            other => panic!("预期外部更新回执（回放），得到 {other:?}"),
        };
        assert_eq!(second.status, ExternalDeliveryStatus::Replayed);
        assert!(second.analysis.is_none() && second.imported.is_none());
        assert_eq!(env.svc.changes.changes.len(), 1, "重复投递不得重复触发变更分析");
        assert!(env.svc.audits[audits_before..]
            .iter()
            .any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_EVENT_REPLAYED) && a.reason.contains("pm-ext")));

        // 同键异文：冲突拒绝（digest-conflict 审计），状态不变
        let mut conflict = ext2.clone();
        if let FactoryRequest::RequirementExternalUpdate { source_text, .. } = &mut conflict {
            *source_text = "1. 改过的原文\n2. 审计日志留存 180 天\n3. 密钥文件权限 0600".into();
        }
        assert!(matches!(
            env.svc.handle_uds(alice, conflict),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        assert!(env.svc.audits.iter().any(|a| !a.allowed && a.reason.starts_with(AUDIT_LABEL_EVENT_DIGEST_CONFLICT)));
        assert_eq!(env.svc.changes.changes.len(), 1);

        // 同 rev 换源：拒绝（与内部导入同一规则）；不同来源的新 rev 允许（独立复合键）
        let mut other_source = ext2.clone();
        if let FactoryRequest::RequirementExternalUpdate { source_id, .. } = &mut other_source {
            *source_id = "pm-other".into();
        }
        assert!(matches!(
            env.svc.handle_uds(alice, other_source.clone()),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));
        // 新来源的下一修订（rev 3）仍按独立键落库并可再次分析
        let ext3 = FactoryRequest::RequirementExternalUpdate {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: set.into(),
            source_id: "pm-ext".into(),
            rev: 3,
            source_anchor: "p3#1".into(),
            source_text: "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600\n4. 新增离线打包".into(),
            items: {
                let mut items = v2_plans();
                items.push(ItemPlan { acceptance: vec!["打包可验证".into()], owner: "dave".into(), iteration: "iter-3".into(), capacity: 2 });
                items
            },
            max_depth: 0,
        };
        let third = match env.svc.handle_uds(alice, ext3) {
            FactoryResponse::RequirementExternalUpdate(d) => d,
            other => panic!("预期外部更新回执（rev 3），得到 {other:?}"),
        };
        assert_eq!(third.status, ExternalDeliveryStatus::Applied);
        assert!(third.analysis.is_some());
        assert_eq!(env.svc.changes.changes.len(), 2);

        // 版本回退（新来源、新键但 rev 低于该集已有最高版）
        let reg = FactoryRequest::RequirementImport {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: "req-reg".into(),
            rev: 2,
            source_id: "src-1".into(),
            source_anchor: "p2#1".into(),
            source_text: "1. 支持离线推理".into(),
            items: vec![ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 }],
        };
        assert!(matches!(env.svc.handle_uds(alice, reg), FactoryResponse::Requirement(_)));
        let regress = FactoryRequest::RequirementExternalUpdate {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: "req-reg".into(),
            source_id: "pm-new".into(),
            rev: 1,
            source_anchor: "p1#1".into(),
            source_text: "1. 支持离线推理".into(),
            items: vec![ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 }],
            max_depth: 0,
        };
        assert!(matches!(
            env.svc.handle_uds(alice, regress),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 按来源定位：pm-ext 两代（rev 2/3）+ 变更状态；内部来源 src-1 一代（无外部回执）;
        // 未知来源空视图；空来源 ID EINVAL
        let view = match env.svc.handle_uds(alice, FactoryRequest::RequirementSourceQuery { source_id: "pm-ext".into() }) {
            FactoryResponse::RequirementSource(v) => v,
            other => panic!("预期 RequirementSource，得到 {other:?}"),
        };
        assert_eq!(
            view.iter().map(|e| (e.set_id.as_str(), e.rev, e.external.is_some())).collect::<Vec<_>>(),
            vec![("req-ext", 2u64, true), ("req-ext", 3u64, true)]
        );
        assert!(view.iter().all(|e| e.change_state.is_some()));
        assert_eq!(view[0].space_id, "proj-a");
        let internal = match env.svc.handle_uds(alice, FactoryRequest::RequirementSourceQuery { source_id: "src-1".into() }) {
            FactoryResponse::RequirementSource(v) => v,
            other => panic!("预期 RequirementSource，得到 {other:?}"),
        };
        assert!(internal.iter().any(|e| e.set_id == "req-ext" && e.rev == 1 && e.external.is_none() && e.change_state.is_none()));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementSourceQuery { source_id: "ghost".into() }),
            FactoryResponse::RequirementSource(v) if v.is_empty()
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementSourceQuery { source_id: " ".into() }),
            FactoryResponse::Err { code, .. } if code == abi::EINVAL
        ));

        // 新变体角色闸门：EndUser 不得分析/确认/外部投递（EPERM）；Developer 不得确认（批准类）；
        // 外组织成员与无成员读查询不出本空间数据；Admin 可见全量
        let gina = scoped_caller(1007);
        let erin = scoped_caller(1005);
        let bob = scoped_caller(1002);
        for req in [
            FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 },
            FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 },
            ext2.clone(),
        ] {
            assert!(
                matches!(env.svc.handle_uds(gina, req), FactoryResponse::Err { code, .. } if code == abi::EPERM),
                "EndUser 必须被角色闸门拦截"
            );
        }
        assert!(matches!(
            env.svc.handle_uds(erin, FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // Developer 可触发分析（推进类动作 + proj-a 成员）：命中在档回放
        assert!(matches!(
            env.svc.handle_uds(erin, FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 }),
            FactoryResponse::RequirementChange(_)
        ));
        // 外组织成员（bob：beta → proj-b）写请求按对象空间成员层拦截；读查询只见可见域（空）
        assert!(matches!(
            env.svc.handle_uds(bob, FactoryRequest::RequirementChangeAnalyze { organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0 }),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        assert!(matches!(
            env.svc.handle_uds(bob, FactoryRequest::RequirementChangeList { set_id: Some(set.into()) }),
            FactoryResponse::RequirementChanges(v) if v.is_empty()
        ));
        assert!(matches!(
            env.svc.handle_uds(bob, FactoryRequest::RequirementSourceQuery { source_id: "pm-ext".into() }),
            FactoryResponse::RequirementSource(v) if v.is_empty()
        ));
        assert!(matches!(
            env.svc.handle_uds(gina, FactoryRequest::RequirementSourceQuery { source_id: "pm-ext".into() }),
            FactoryResponse::RequirementSource(v) if v.is_empty()
        ));
        match env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::RequirementChangeList { set_id: None }) {
            FactoryResponse::RequirementChanges(list) => assert_eq!(list.len(), 2, "Admin 可见全量变更记录: {list:?}"),
            other => panic!("预期 RequirementChanges，得到 {other:?}"),
        }
        match env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::RequirementSourceQuery { source_id: "pm-ext".into() }) {
            FactoryResponse::RequirementSource(v) => assert_eq!(v.len(), 2),
            other => panic!("预期 RequirementSource，得到 {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// F-1 回归：修订谱系绑定空间。bob 仅为 proj-bob（同组织 alpha）成员——
    /// 不得把 rev2 导入到 proj-bob、不得经外部更新落地、不得跨空间读取 proj-a 的
    /// 基线/草案/里程碑/计划，也不得撤销 proj-a 的批准态。拒绝留审计且核心状态不变。
    #[test]
    fn requirement_revision_lineage_rejects_cross_space_reads_and_invalidation() {
        let mut env = governed_env("req-cross-space");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002);
        let admin = UdsCaller::root(None);
        let set = "req-x";
        let bob_space = "proj-bob";
        // bob 专属的同组织项目空间（挂在 alpha 的 dept-a 下），bob 仅在此空间有成员关系
        let mut sp = sample_space(bob_space);
        sp.kind = SpaceKind::Project;
        sp.parent_id = Some("dept-a".into());
        assert!(matches!(env.svc.handle_uds(admin, FactoryRequest::SpaceCreate(sp)), FactoryResponse::Ok));
        let mut members = standard_members();
        members.push(("alpha", bob_space, "bob", "qa", 1, None));
        write_memberships_file(&env.memberships_path, &members);

        // alice 在 proj-a 导入 rev1 → 冻结 → 已批准下游（排期、草案签发、版本计划）
        assert!(matches!(
            env.svc.handle_uds(alice, clean_import(set, 1, "src-1", false)),
            FactoryResponse::Requirement(_)
        ));
        submit_reports_rev(&mut env.svc, alice, set, 1);
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-x".into(), iteration: "iter-1".into(), release: "rel-x".into(), capacity: 9,
            }),
            FactoryResponse::MilestoneScheduled { .. }
        ));
        let draft = match env.svc.handle_uds(
            alice,
            FactoryRequest::RequirementDraftGenerate { organization: "alpha".into(), set_id: set.into(), rev: 1 },
        ) {
            FactoryResponse::Draft(d) => d,
            other => panic!("预期草案，得到 {other:?}"),
        };
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementDraftIssue {
                organization: "alpha".into(), set_id: set.into(), rev: 1, sections: draft.sections.clone(),
            }),
            FactoryResponse::Draft(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementVersionPlan {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
                milestone_id: "ms-x".into(), plan_id: "vp-x".into(), role: "ai-code".into(), group_capacity: [3, 4],
            }),
            FactoryResponse::Plan(_)
        ));

        // 1) bob 把 rev2 导入到自己的空间：谱系绑定 proj-a → 拒绝 + 审计，状态不变
        let mut bob_import = clean_import(set, 2, "src-1", true);
        if let FactoryRequest::RequirementImport { space_id, .. } = &mut bob_import {
            *space_id = bob_space.into();
        } else {
            unreachable!("clean_import 构造 RequirementImport");
        }
        let denied_import = env.svc.handle_uds(bob, bob_import);
        assert!(
            matches!(&denied_import, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("谱系")),
            "{denied_import:?}"
        );
        assert!(env.svc.requirements.get("alpha", set, 2).is_none(), "跨空间 rev2 不得落库");
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "bob"
                && a.target == format!("requirement:alpha@{set}:2")
                && a.reason.contains("跨空间修订谱系拒绝")),
            "跨空间导入拒绝须入审计"
        );

        // 2) 同一路径经外部更新（space_id 属 bob 可见空间）：同样拒绝 + 审计
        let ext_cross = FactoryRequest::RequirementExternalUpdate {
            organization: "alpha".into(),
            space_id: bob_space.into(),
            set_id: set.into(),
            source_id: "pm-ext".into(),
            rev: 2,
            source_anchor: "p2#1".into(),
            source_text: "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600".into(),
            items: v2_plans(),
            max_depth: 0,
        };
        let denied_ext = env.svc.handle_uds(bob, ext_cross);
        assert!(
            matches!(&denied_ext, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("谱系")),
            "{denied_ext:?}"
        );
        assert!(env.svc.requirements.get("alpha", set, 2).is_none());
        assert!(env.svc.changes.external.is_empty(), "跨空间外部更新不得记回执");
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "bob"
                && a.target == format!("requirement:alpha@{set}:2")
                && a.reason.contains("跨空间修订谱系拒绝")
                && a.reason.contains("外部需求更新")),
            "跨空间外部更新拒绝须入审计"
        );
        assert!(env.svc.requirements.get("alpha", set, 1).unwrap().frozen.as_ref().unwrap().invalidated.is_none());

        // 3) 模拟旧缺陷已绕过导入校验落地到 bob 空间的 rev2：分析与确认都不得跨空间读取/撤销
        let cross_v2 = build_requirement_set(
            "alpha", bob_space, set, 2, "src-1", "p2#1",
            "1. 支持离线推理\n2. 审计日志留存 365 天\n3. 密钥文件权限 0600",
            &v2_plans(), "bob", 9_000,
        )
        .unwrap();
        env.svc.requirements.sets.insert(RequirementStore::key("alpha", set, 2), cross_v2);
        let bob_analyze = env.svc.handle_uds(
            bob,
            FactoryRequest::RequirementChangeAnalyze {
                organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0,
            },
        );
        assert!(
            matches!(&bob_analyze, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "bob 对上一版空间不可见，分析须成员层拦截: {bob_analyze:?}"
        );
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "bob"
                && a.target == format!("requirement:alpha@{set}:2")
                && a.reason.contains("proj-a")),
            "跨空间分析须留否认审计"
        );
        assert!(env.svc.changes.changes.is_empty());

        // Admin 不受成员层约束，仍被核心跨空间谱系校验拒绝（EINVAL）
        let admin_analyze = env.svc.handle_uds(
            admin,
            FactoryRequest::RequirementChangeAnalyze {
                organization: "alpha".into(), set_id: set.into(), rev: 2, max_depth: 0,
            },
        );
        assert!(
            matches!(&admin_analyze, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("空间")),
            "{admin_analyze:?}"
        );
        assert!(env.svc.changes.changes.is_empty());

        // 模拟旧缺陷遗留的跨空间分析记录（Analyzed）：确认亦须拒绝，且不得撤销 proj-a 批准
        env.svc.changes.changes.insert(
            ChangeStore::key("alpha", set, 2),
            ChangeRecord {
                organization: "alpha".into(),
                space_id: bob_space.into(),
                set_id: set.into(),
                prev_rev: 1,
                next_rev: 2,
                changes: vec![factory_core::change::ItemChange {
                    item_id: format!("{set}-0002"),
                    kind: ChangeKind::Modified { fields: vec!["text".into()] },
                }],
                impact: factory_core::change::ImpactReport {
                    by_group: factory_core::change::GROUPS
                        .iter()
                        .map(|g| ((*g).to_string(), Vec::new()))
                        .collect(),
                    unknown: Vec::new(),
                    truncated: false,
                    omissions: Vec::new(),
                },
                max_depth: DEFAULT_IMPACT_MAX_DEPTH,
                analyzed_by: "bob".into(),
                analyzed_at_ms: 1,
                state: ChangeState::Analyzed,
            },
        );
        let bob_confirm = env.svc.handle_uds(
            bob,
            FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 },
        );
        assert!(
            matches!(&bob_confirm, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{bob_confirm:?}"
        );
        let admin_confirm = env.svc.handle_uds(
            admin,
            FactoryRequest::RequirementChangeConfirm { organization: "alpha".into(), set_id: set.into(), rev: 2 },
        );
        assert!(
            matches!(&admin_confirm, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("空间")),
            "{admin_confirm:?}"
        );
        assert!(
            env.svc.requirements.get("alpha", set, 1).unwrap().frozen.as_ref().unwrap().invalidated.is_none(),
            "跨空间确认不得撤销 proj-a 基线"
        );
        assert!(
            env.svc.plans.drafts.get(&PlanStore::draft_key("alpha", set, 1)).unwrap().invalidated.is_none(),
            "跨空间确认不得撤销 proj-a 已签发草案"
        );
        assert!(matches!(env.svc.changes.get("alpha", set, 2).unwrap().state, ChangeState::Analyzed));
        assert!(
            !env.svc.audits.iter().any(|a| a.allowed && a.reason.starts_with(AUDIT_LABEL_REQ_APPROVAL_INVALIDATED)),
            "跨空间确认不得产出批准失效审计"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// F-2 回归：里程碑容量累加溢出 ([1, u64::MAX], capacity=1)——不 panic、
    /// 不回绕装包；超量项按容量超限回池，planned_capacity 为已装项之和。
    #[test]
    fn milestone_schedule_capacity_overflow_keeps_capacity_semantics() {
        let mut env = governed_env("req-capacity-overflow");
        let alice = scoped_caller(1001);
        let set = "req-o";
        let import = FactoryRequest::RequirementImport {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            set_id: set.into(),
            rev: 1,
            source_id: "src-1".into(),
            source_anchor: "p1#1".into(),
            source_text: "1. 甲\n2. 乙".into(),
            items: vec![
                ItemPlan { acceptance: vec!["甲可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 1 },
                ItemPlan { acceptance: vec!["乙可验证".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: u64::MAX },
            ],
        };
        assert!(matches!(env.svc.handle_uds(alice, import), FactoryResponse::Requirement(_)));
        submit_reports_rev(&mut env.svc, alice, set, 1);
        assert!(matches!(
            env.svc.handle_uds(alice, FactoryRequest::RequirementFreeze {
                organization: "alpha".into(), set_id: set.into(), rev: 1,
            }),
            FactoryResponse::Requirement(_)
        ));
        let resp = env.svc.handle_uds(
            alice,
            FactoryRequest::MilestoneSchedule {
                organization: "alpha".into(),
                set_id: set.into(),
                rev: 1,
                milestone_id: "ms-o".into(),
                iteration: "iter-1".into(),
                release: "rel-o".into(),
                capacity: 1,
            },
        );
        let FactoryResponse::MilestoneScheduled { milestone, returned } = resp else {
            panic!("预期 MilestoneScheduled，得到 {resp:?}");
        };
        assert_eq!(milestone.item_ids, vec![format!("{set}-0001")], "u64::MAX 条目不得装入");
        assert_eq!(milestone.planned_capacity, 1, "已装容量不得回绕为 0");
        assert_eq!(returned.len(), 1, "{returned:?}");
        assert_eq!(returned[0].item_id, format!("{set}-0002"));
        assert_eq!(returned[0].reason, POOL_REASON_CAPACITY);
        assert_eq!(env.svc.plans.pool.len(), 1, "超量项显式回池");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 09.1 质量证据中心测试辅助 ——

    fn standards_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        standard_id: Option<&str>,
    ) -> Vec<StandardRecord> {
        match svc.handle_uds(
            caller,
            FactoryRequest::StandardsList { standard_id: standard_id.map(String::from) },
        ) {
            FactoryResponse::Standards(v) => v,
            other => panic!("预期 Standards，得到 {other:?}"),
        }
    }

    fn applicability_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        organization: &str,
        space_id: &str,
        object_type: &str,
    ) -> Vec<ClauseApplicability> {
        match svc.handle_uds(
            caller,
            FactoryRequest::StandardsApplicability {
                organization: organization.into(),
                space_id: space_id.into(),
                object_type: object_type.into(),
            },
        ) {
            FactoryResponse::StandardsApplicability(v) => v,
            other => panic!("预期 StandardsApplicability，得到 {other:?}"),
        }
    }

    fn package_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        organization: &str,
        space_id: &str,
        object_type: &str,
        artifact_digest: &str,
    ) -> (ReadinessReport, Vec<EvidenceRecord>) {
        match svc.handle_uds(
            caller,
            FactoryRequest::Gjb5000bPackage {
                organization: organization.into(),
                space_id: space_id.into(),
                object_type: object_type.into(),
                artifact_digest: artifact_digest.into(),
            },
        ) {
            FactoryResponse::EvidencePackage { report, evidence } => (report, evidence),
            other => panic!("预期 EvidencePackage，得到 {other:?}"),
        }
    }

    fn export_438c(
        export_id: &str,
        template_id: &str,
        template_version: &str,
        digest: &str,
        input: &SrsInput,
        references: &[&str],
    ) -> FactoryRequest {
        FactoryRequest::Gjb438cExportCreate {
            export_id: export_id.into(),
            template_id: template_id.into(),
            template_version: template_version.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            object_type: "srs".into(),
            artifact_digest: digest.into(),
            input: input.clone(),
            references: references.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// 09.1 质量证据中心（9.02）：多标准并存（同 ID 多版本 + 草稿不参与）、确定性冲突检测、
    /// 裁决后不阻塞、豁免带例外期限且过期不豁免、逐条适用与豁免依据清单、可见域过滤与
    /// 角色闸门、重启（WAL 重放）一致。
    #[test]
    fn standards_catalog_conflicts_and_adjudication_flow() {
        let mut env = governed_env("standards-flow");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002);
        let gina = scoped_caller(1007);

        // 角色闸门（EndUser 无 WorkflowCreate）：登记标准 EPERM + 否认审计，不得落库
        let denied = env.svc.handle_uds(
            gina,
            FactoryRequest::StandardsRegister {
                standard_id: "gb-a".into(),
                category: StandardCategory::National,
                version: "1".into(),
                organizations: vec!["alpha".into()],
                spaces: vec![],
                object_types: vec!["srs".into()],
                source: "src-formal".into(),
            },
        );
        assert!(
            matches!(&denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{denied:?}"
        );
        assert!(env.svc.standards.standards.is_empty(), "角色拒绝不得落库");
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "gina"
                && a.target == "standard:gb-a@1"),
            "角色拒绝须入审计"
        );

        // 多标准并存：gb-a（国标，组织 alpha × 全域空间）、gb-a@2（同 ID 第二版本）、
        // gjb-b（国军标，组织 alpha × proj-a，与 gb-a@1 范围重叠）、gb-draft（草稿不参与）
        let register = |svc: &mut FactoryService<MockRuntimeClient, MockExec>,
                        caller: UdsCaller,
                        id: &str,
                        version: &str,
                        category: StandardCategory,
                        spaces: Vec<String>|
         -> StandardRecord {
            match svc.handle_uds(
                caller,
                FactoryRequest::StandardsRegister {
                    standard_id: id.into(),
                    category,
                    version: version.into(),
                    organizations: vec!["alpha".into()],
                    spaces,
                    object_types: vec!["srs".into()],
                    source: "src-formal".into(),
                },
            ) {
                FactoryResponse::Standard(rec) => rec,
                other => panic!("预期 Standard，得到 {other:?}"),
            }
        };
        let reg_gb_a = register(&mut env.svc, alice, "gb-a", "1", StandardCategory::National, vec![]);
        assert_eq!((reg_gb_a.standard_id.as_str(), reg_gb_a.version.as_str()), ("gb-a", "1"));
        assert!(matches!(reg_gb_a.status, StandardStatus::Draft), "登记为草稿（受控须显式批准）");
        assert!(!reg_gb_a.controlled());
        let _ = register(&mut env.svc, alice, "gb-a", "2", StandardCategory::National, vec![]);
        let _ = register(
            &mut env.svc,
            alice,
            "gjb-b",
            "1",
            StandardCategory::Gjb,
            vec!["proj-a".into()],
        );
        let reg_draft = register(
            &mut env.svc,
            alice,
            "gb-draft",
            "1",
            StandardCategory::National,
            vec!["proj-a".into()],
        );
        assert!(!reg_draft.controlled());

        // 幂等键（标准 ID × 版本）重复登记拒绝
        let dup = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsRegister {
                standard_id: "gb-a".into(),
                category: StandardCategory::National,
                version: "1".into(),
                organizations: vec!["alpha".into()],
                spaces: vec![],
                object_types: vec!["srs".into()],
                source: "src-formal".into(),
            },
        );
        assert!(
            matches!(&dup, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("已存在")),
            "{dup:?}"
        );

        // 标准受控（标准管理员批准生效）：受控才参与核查与冲突检测
        for (id, version) in [("gb-a", "1"), ("gjb-b", "1")] {
            let controlled = match env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsControl { standard_id: id.into(), version: version.into() },
            ) {
                FactoryResponse::Standard(s) => s,
                other => panic!("预期 Standard（受控），得到 {other:?}"),
            };
            assert!(controlled.controlled(), "{id}@{version} 受控");
            assert!(
                env.svc.audits.iter().any(|a| a.allowed
                    && a.actor == "alice"
                    && a.target == format!("standard:{id}@{version}")
                    && a.reason.starts_with(AUDIT_LABEL_STANDARD_CONTROLLED)),
                "标准受控须入台账审计"
            );
        }

        // 条款登记：跨标准同主题（crypto/retention）+ 草稿标准条款（不参与）
        for (clause_id, std, ver, topic) in [
            ("c-gb-crypto", "gb-a", "1", "crypto"),
            ("c-gjb-crypto", "gjb-b", "1", "crypto"),
            ("c-gb-ret", "gb-a", "1", "retention"),
            ("c-gjb-ret", "gjb-b", "1", "retention"),
            ("c-draft-crypto", "gb-draft", "1", "crypto"),
        ] {
            assert!(
                matches!(
                    env.svc.handle_uds(
                        alice,
                        FactoryRequest::StandardsClauseRegister {
                            clause_id: clause_id.into(),
                            standard_id: std.into(),
                            standard_version: ver.into(),
                            topic: topic.into(),
                            anchor: "a1#1".into(),
                            rule_version: "r1".into(),
                        },
                    ),
                    FactoryResponse::Clause(c) if c.clause_id == clause_id
                ),
                "条款 {clause_id} 登记失败"
            );
        }

        // 逐条适用清单（按对象类型/空间过滤）：受控标准在范围内条款逐条适用，草稿条款不出现
        let listing = applicability_of(&mut env.svc, alice, "alpha", "proj-a", "srs");
        assert_eq!(
            listing
                .iter()
                .map(|e| (e.clause_id.as_str(), e.standard.as_str(), e.topic.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("c-gb-crypto", "gb-a@1", "crypto"),
                ("c-gb-ret", "gb-a@1", "retention"),
                ("c-gjb-crypto", "gjb-b@1", "crypto"),
                ("c-gjb-ret", "gjb-b@1", "retention"),
            ],
            "草稿标准条款 c-draft-crypto 不参与适用清单"
        );
        assert!(listing.iter().all(|e| matches!(e.status, ClauseCompliance::Applied)));
        assert!(listing
            .iter()
            .all(|e| e.basis.contains("受控") && e.basis.contains("适用范围匹配")));

        // 外组织成员（bob：beta → proj-b）读 alpha/proj-a 适用清单被成员层拦截 + 否认审计
        let bob_applicability = env.svc.handle_uds(
            bob,
            FactoryRequest::StandardsApplicability {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "srs".into(),
            },
        );
        assert!(
            matches!(&bob_applicability, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{bob_applicability:?}"
        );
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "bob"
                && a.target == "standards:applicability:alpha:proj-a:srs"),
            "成员层拒绝须入审计"
        );
        let bob_package = env.svc.handle_uds(
            bob,
            FactoryRequest::Gjb5000bPackage {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "srs".into(),
                artifact_digest: "digest-0".into(),
            },
        );
        assert!(
            matches!(&bob_package, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{bob_package:?}"
        );
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "bob"
            && a.target == "readiness:alpha:proj-a:srs"));

        // 新变体角色闸门：EndUser 不得签署/裁决/授权模板（EPERM）
        for req in [
            FactoryRequest::StandardsClauseSignoff {
                clause_id: "c-gb-crypto".into(),
                digest: "digest-0".into(),
                valid_until_ms: now_ms() + 60_000,
            },
            FactoryRequest::StandardsAdjudicate {
                left: "c-gb-crypto".into(),
                right: "c-gjb-crypto".into(),
                outcome: Adjudication::Adopt { winner: "c-gb-crypto".into() },
                basis: "x".into(),
            },
            FactoryRequest::StandardsTemplateAuthorize { template_id: "tpl-x".into(), version: "1".into() },
        ] {
            assert!(
                matches!(env.svc.handle_uds(gina, req), FactoryResponse::Err { code, .. } if code == abi::EPERM),
                "EndUser 必须被角色闸门拦截"
            );
        }

        // 冲突检测：跨标准同主题且范围重叠 → 2 对（确定性规则）；草稿条款不构成冲突对
        let (report0, evidence0) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-0");
        assert!(evidence0.is_empty(), "尚无登记证据");
        assert_eq!(
            report0
                .open_conflicts
                .iter()
                .map(|p| (p.left.as_str(), p.right.as_str(), p.topic.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("c-gb-crypto", "c-gjb-crypto", "crypto"),
                ("c-gb-ret", "c-gjb-ret", "retention"),
            ]
        );
        assert_eq!(report0.clauses, vec!["c-gb-crypto", "c-gb-ret", "c-gjb-crypto", "c-gjb-ret"]);
        assert!(!report0.passed, "缺证据、缺签署且冲突未决 → 不通过");
        assert_eq!(report0.report.missing_items.len(), 6);
        assert_eq!(report0.note, READINESS_NOTE);

        // 非冲突对（草稿标准条款）不可裁决
        let not_conflict = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsAdjudicate {
                left: "c-draft-crypto".into(),
                right: "c-gb-crypto".into(),
                outcome: Adjudication::Adopt { winner: "c-gb-crypto".into() },
                basis: "依据说明".into(),
            },
        );
        assert!(
            matches!(&not_conflict, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("冲突")),
            "{not_conflict:?}"
        );

        // 裁决（采纳某条款）：裁决后该对不再阻塞
        let adjudicated = match env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsAdjudicate {
                left: "c-gb-crypto".into(),
                right: "c-gjb-crypto".into(),
                outcome: Adjudication::Adopt { winner: "c-gb-crypto".into() },
                basis: "国标优先，国军标条款作参考".into(),
            },
        ) {
            FactoryResponse::StandardsAdjudication(rec) => rec,
            other => panic!("预期 StandardsAdjudication，得到 {other:?}"),
        };
        assert_eq!(
            (
                adjudicated.left.as_str(),
                adjudicated.right.as_str(),
                adjudicated.adjudicator.as_str()
            ),
            ("c-gb-crypto", "c-gjb-crypto", "alice")
        );
        assert_eq!(adjudicated.outcome, Adjudication::Adopt { winner: "c-gb-crypto".into() });
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.target == "standards-conflict:c-gb-crypto|c-gjb-crypto"
            && a.reason.starts_with(AUDIT_LABEL_CONFLICT_ADJUDICATED)
            && a.reason.contains("国标优先")));
        // 重复裁决拒绝
        let again = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsAdjudicate {
                left: "c-gb-crypto".into(),
                right: "c-gjb-crypto".into(),
                outcome: Adjudication::Coexist {
                    first: "c-gb-crypto".into(),
                    second: "c-gjb-crypto".into(),
                },
                basis: "再裁".into(),
            },
        );
        assert!(
            matches!(&again, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("已裁决")),
            "{again:?}"
        );

        // 豁免裁决：条款 + 原因 + 批准人 + 例外期限（时间戳；过期不豁免）
        let deadline = now_ms() + 600;
        let exempted = match env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsAdjudicate {
                left: "c-gb-ret".into(),
                right: "c-gjb-ret".into(),
                outcome: Adjudication::Exempt {
                    clause: "c-gjb-ret".into(),
                    reason: "过渡期沿用集团旧规".into(),
                    valid_until_ms: deadline,
                },
                basis: "项目过渡期豁免，到期复核".into(),
            },
        ) {
            FactoryResponse::StandardsAdjudication(rec) => rec,
            other => panic!("预期 StandardsAdjudication（豁免），得到 {other:?}"),
        };
        assert_eq!(
            exempted.outcome,
            Adjudication::Exempt {
                clause: "c-gjb-ret".into(),
                reason: "过渡期沿用集团旧规".into(),
                valid_until_ms: deadline,
            }
        );
        assert!(
            env.svc.audits.iter().any(|a| a.allowed
                && a.target == "clause:c-gjb-ret"
                && a.reason.starts_with(AUDIT_LABEL_CLAUSE_EXEMPTED)
                && a.reason.contains("过渡期沿用集团旧规")
                && a.reason.contains("alice")
                && a.reason.contains(&deadline.to_string())),
            "豁免依据（条款/原因/批准人/例外期限）须入审计"
        );

        // 豁免有效期内：c-gjb-ret 状态 = 豁免（带依据）；驳回后其余条款仍适用
        let listing_active = applicability_of(&mut env.svc, alice, "alpha", "proj-a", "srs");
        let ret = listing_active.iter().find(|e| e.clause_id == "c-gjb-ret").expect("c-gjb-ret 在清单内");
        match &ret.status {
            ClauseCompliance::Exempted { reason, approved_by, valid_until_ms } => {
                assert_eq!(reason, "过渡期沿用集团旧规");
                assert_eq!(approved_by, "alice");
                assert_eq!(*valid_until_ms, deadline);
            }
            other => panic!("豁免有效期内应为 Exempted，得到 {other:?}"),
        }
        assert!(ret.basis.contains("豁免依据") && ret.basis.contains("项目过渡期豁免"));
        assert_eq!(ret.standard, "gjb-b@1", "豁免依据须带适用标准版本");

        // 裁决后冲突对不再阻塞（豁免期内 c-gjb-ret 不适用）
        let (report1, _) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-0");
        assert!(report1.open_conflicts.is_empty(), "裁决后冲突对不再阻塞");
        assert_eq!(report1.clauses, vec!["c-gb-crypto", "c-gb-ret", "c-gjb-crypto"]);
        assert_eq!(report1.missing_clause_proofs.len(), 3);
        assert!(!report1.passed);

        // 例外期限过期：豁免不豁免，恢复适用并在依据中注明
        std::thread::sleep(std::time::Duration::from_millis(750));
        let listing_after = applicability_of(&mut env.svc, alice, "alpha", "proj-a", "srs");
        let ret_after = listing_after
            .iter()
            .find(|e| e.clause_id == "c-gjb-ret")
            .expect("c-gjb-ret 仍在清单内");
        assert!(matches!(ret_after.status, ClauseCompliance::Applied), "过期豁免恢复适用: {ret_after:?}");
        assert!(
            ret_after.basis.contains("过期") && ret_after.basis.contains("恢复适用"),
            "过期豁免恢复适用的依据须注明: {}",
            ret_after.basis
        );
        assert!(listing_after.iter().all(|e| matches!(e.status, ClauseCompliance::Applied)));
        let (report2, _) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-0");
        assert!(report2.open_conflicts.is_empty(), "已裁决的冲突对仍不阻塞");
        assert_eq!(report2.clauses, vec!["c-gb-crypto", "c-gb-ret", "c-gjb-crypto", "c-gjb-ret"]);

        // 多标准并存查询 + 可见域过滤：alice 见 4 个（gb-a 两版本 + gjb-b + gb-draft）；
        // bob（beta）与无可见域 gina 都看不到 alpha 适用范围的标准
        let all_alice = standards_of(&mut env.svc, alice, None);
        assert_eq!(
            all_alice
                .iter()
                .map(|s| (s.standard_id.as_str(), s.version.as_str(), s.category))
                .collect::<Vec<_>>(),
            vec![
                ("gb-a", "1", StandardCategory::National),
                ("gb-a", "2", StandardCategory::National),
                ("gb-draft", "1", StandardCategory::National),
                ("gjb-b", "1", StandardCategory::Gjb),
            ],
            "多标准并存 + 同 ID 多版本共存"
        );
        let only_gb_a = standards_of(&mut env.svc, alice, Some("gb-a"));
        assert_eq!(only_gb_a.len(), 2, "按标准 ID 过滤出同 ID 两版本");
        assert!(standards_of(&mut env.svc, bob, None).is_empty(), "beta 成员看不到 alpha 范围的标准");
        assert!(standards_of(&mut env.svc, gina, None).is_empty(), "无可见域主体看不到任何标准");

        // 重启（WAL 重放）一致：标准/条款/裁决逐字段一致，适用清单同口径
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.standards, env.svc.standards, "重启后标准目录/条款/裁决/签署逐字段一致");
        let restarted_listing = applicability_of(&mut restarted, alice, "alpha", "proj-a", "srs");
        let statuses = |v: &[ClauseApplicability]| {
            v.iter()
                .map(|e| (e.clause_id.clone(), matches!(e.status, ClauseCompliance::Applied)))
                .collect::<Vec<_>>()
        };
        assert_eq!(statuses(&restarted_listing), statuses(&listing_after), "重启后逐条适用清单一致");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.1 冲突裁决的成员层（终审 I-1 / M-6）：裁决对的两条条款各自所属标准的适用范围
    /// 都须在调用方可见域内——按 core `adjudicate` 的同一规范化（字节序）逐条校验，任一条
    /// 不可见即拒绝，结果与调用方给的参数顺序无关；审计目标同样按规范化顺序落账。
    #[test]
    fn conflict_adjudication_scope_checks_both_clauses_order_independently() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-adj-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("workspaces").join("wf");
        std::fs::create_dir_all(&ws).unwrap();
        let mut svc = mk_svc(&dir);
        // 同一组织下的两个并列项目空间：dept-a（部门根）→ s1 / s2
        for (id, kind, parent) in [
            ("dept-a", SpaceKind::Department, None),
            ("s1", SpaceKind::Project, Some("dept-a")),
            ("s2", SpaceKind::Project, Some("dept-a")),
        ] {
            let mut sp = sample_space(id);
            sp.kind = kind;
            sp.parent_id = parent.map(String::from);
            assert!(matches!(
                svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sp)),
                FactoryResponse::Ok
            ));
        }
        let actors_path = dir.join("actors.toml");
        std::fs::write(&actors_path, GOV_ACTORS_TOML).unwrap();
        let memberships_path = dir.join("memberships.toml");
        // alice（Architect）锚定部门根 → s1、s2 都可见；erin（Developer）只锚定 s1
        write_memberships_file(
            &memberships_path,
            &[
                ("alpha", "dept-a", "alice", "qa", 1, None),
                ("alpha", "s1", "erin", "dev", 1, None),
            ],
        );
        let mut svc = svc.with_auth(&actors_path, None).unwrap().with_memberships(&memberships_path).unwrap();

        let alice = scoped_caller(1001);
        let erin = scoped_caller(1005);
        let gina = scoped_caller(1007);

        // 标准 A 适用范围 s1+s2，标准 B 适用范围只有 s2（两者在 s2 重叠 → 同主题条款成冲突对）
        for (id, category, spaces) in [
            ("std-a", StandardCategory::National, vec!["s1".to_string(), "s2".to_string()]),
            ("std-b", StandardCategory::Gjb, vec!["s2".to_string()]),
        ] {
            assert!(
                matches!(
                    svc.handle_uds(
                        alice,
                        FactoryRequest::StandardsRegister {
                            standard_id: id.into(),
                            category,
                            version: "1".into(),
                            organizations: vec!["alpha".into()],
                            spaces,
                            object_types: vec!["srs".into()],
                            source: "src-formal".into(),
                        },
                    ),
                    FactoryResponse::Standard(_)
                ),
                "标准 {id} 登记失败"
            );
            assert!(
                matches!(
                    svc.handle_uds(
                        alice,
                        FactoryRequest::StandardsControl { standard_id: id.into(), version: "1".into() },
                    ),
                    FactoryResponse::Standard(_)
                ),
                "标准 {id} 受控失败"
            );
        }
        for (clause_id, std) in [("a1", "std-a"), ("b1", "std-b")] {
            assert!(
                matches!(
                    svc.handle_uds(
                        alice,
                        FactoryRequest::StandardsClauseRegister {
                            clause_id: clause_id.into(),
                            standard_id: std.into(),
                            standard_version: "1".into(),
                            topic: "crypto".into(),
                            anchor: "a1#1".into(),
                            rule_version: "r1".into(),
                        },
                    ),
                    FactoryResponse::Clause(_)
                ),
                "条款 {clause_id} 登记失败"
            );
        }
        // 前提：冲突检测确实给出该对（跨标准、同主题、范围在 s2 重叠；规范化 left=a1）
        assert_eq!(
            svc.standards
                .detect_conflicts()
                .iter()
                .map(|p| (p.left.as_str(), p.right.as_str(), p.topic.as_str()))
                .collect::<Vec<_>>(),
            vec![("a1", "b1", "crypto")],
            "A/B 同主题且范围在 s2 重叠 → 冲突对"
        );

        let deadline = now_ms() + 60_000;
        let exempt = |left: &str, right: &str| FactoryRequest::StandardsAdjudicate {
            left: left.into(),
            right: right.into(),
            outcome: Adjudication::Exempt {
                clause: "b1".into(),
                reason: "过渡期沿用旧规".into(),
                valid_until_ms: deadline,
            },
            basis: "项目过渡期豁免".into(),
        };
        let adopt = |left: &str, right: &str| FactoryRequest::StandardsAdjudicate {
            left: left.into(),
            right: right.into(),
            outcome: Adjudication::Adopt { winner: "b1".into() },
            basis: "采纳 b1".into(),
        };

        // 只看得见 s1 的主体：两种参数顺序、两种裁决结果都须被成员层拒绝（与顺序无关）
        for req in [exempt("a1", "b1"), exempt("b1", "a1"), adopt("a1", "b1"), adopt("b1", "a1")] {
            let denied = svc.handle_uds(erin, req);
            assert!(
                matches!(&denied, FactoryResponse::Err { code, message }
                    if *code == abi::EPERM && message.contains("成员拦截")),
                "只看得见 s1 的主体不得裁决跨 s2 的冲突对: {denied:?}"
            );
        }
        // 否认审计落在规范化右条款所属标准 B 的范围空间上（四次一致，不随参数顺序漂移）
        assert_eq!(
            svc.audits
                .iter()
                .filter(|a| !a.allowed && a.actor == "erin" && a.target == "standard-scope:s2")
                .count(),
            4,
            "四次拒绝都须落 standard-scope:s2 否认审计"
        );
        // 拒绝不得落裁决台账、不得落放行审计，s2 的条款面不受影响（b1 仍为 Applied）
        assert!(svc.standards.adjudications.is_empty(), "成员层拒绝不得落裁决台账");
        assert!(
            !svc.audits.iter().any(|a| a.allowed && a.target.starts_with("standards-conflict:")),
            "成员层拒绝不得落放行审计"
        );
        let listing_s2 = applicability_of(&mut svc, alice, "alpha", "s2", "srs");
        assert!(
            listing_s2.iter().all(|e| matches!(e.status, ClauseCompliance::Applied)),
            "跨空间拒绝后 s2 的条款面不得变化: {listing_s2:?}"
        );

        // 角色层拒绝的审计目标同样用规范化顺序（EndUser 反序提交）
        let role_denied = svc.handle_uds(gina, adopt("b1", "a1"));
        assert!(
            matches!(&role_denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{role_denied:?}"
        );
        assert!(
            svc.audits
                .iter()
                .any(|a| !a.allowed && a.actor == "gina" && a.target == "standards-conflict:a1|b1"),
            "角色层拒绝的审计目标须按规范化顺序"
        );

        // 对照：s1+s2 都可见的主体（alice）以反序提交同一对 → 裁决成功（证明构造本身可裁决），
        // 台账与审计目标都是规范化顺序
        let adjudicated = match svc.handle_uds(alice, adopt("b1", "a1")) {
            FactoryResponse::StandardsAdjudication(rec) => rec,
            other => panic!("预期 StandardsAdjudication（s1+s2 都可见的主体可裁决），得到 {other:?}"),
        };
        assert_eq!(
            (adjudicated.left.as_str(), adjudicated.right.as_str()),
            ("a1", "b1"),
            "裁决台账按规范化顺序"
        );
        assert!(
            svc.audits.iter().any(|a| a.allowed
                && a.actor == "alice"
                && a.target == "standards-conflict:a1|b1"
                && a.reason.starts_with(AUDIT_LABEL_CONFLICT_ADJUDICATED)),
            "放行审计目标须按规范化顺序"
        );
        assert!(
            !svc.audits.iter().any(|a| a.target == "standards-conflict:b1|a1"),
            "审计目标不得随调用方参数顺序漂移"
        );
        assert_eq!(svc.standards.adjudications.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 09.1 质量证据中心（6.12 P0）：证据登记 → 证据包端到端——六布尔只从登记证据推导
    /// （存在 + 未过期 + 摘要匹配），缺失/过期/摘要不匹配各路径落缺项；过期证据登记被
    /// `expired` 拒绝；条款签署过 `clause_check::supported`；输出注明不授予合规认证；重启一致。
    #[test]
    fn evidence_backed_5000b_package_end_to_end() {
        let mut env = governed_env("evidence-5000b");
        let alice = scoped_caller(1001);
        let gina = scoped_caller(1007);

        // 受控标准 + 条款 + 摘要 digest-A 的签署（未来截止）
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsRegister {
                    standard_id: "gjb-5000b".into(),
                    category: StandardCategory::Gjb,
                    version: "1".into(),
                    organizations: vec!["alpha".into()],
                    spaces: vec!["proj-a".into()],
                    object_types: vec!["srs".into()],
                    source: "src-formal".into(),
                },
            ),
            FactoryResponse::Standard(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsControl { standard_id: "gjb-5000b".into(), version: "1".into() },
            ),
            FactoryResponse::Standard(s) if s.controlled()
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsClauseRegister {
                    clause_id: "c-5000b-req".into(),
                    standard_id: "gjb-5000b".into(),
                    standard_version: "1".into(),
                    topic: "requirements".into(),
                    anchor: "a5#2".into(),
                    rule_version: "r2".into(),
                },
            ),
            FactoryResponse::Clause(c) if c.clause_id == "c-5000b-req"
        ));
        let signed = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsClauseSignoff {
                clause_id: "c-5000b-req".into(),
                digest: "digest-A".into(),
                valid_until_ms: now_ms() + 3_600_000,
            },
        );
        assert!(
            matches!(&signed, FactoryResponse::StandardsSignoff(s) if s.clause_id == "c-5000b-req" && s.digest == "digest-A" && s.signed_by == "alice"),
            "{signed:?}"
        );

        // 六类真实工具记录（工具身份/构建 ID/制品摘要/时间戳/来源引用）逐条登记
        let expires = now_ms() + 3_600_000;
        let kinds = [
            (EvidenceKind::ReqReview, "ev-req"),
            (EvidenceKind::DesignReview, "ev-design"),
            (EvidenceKind::TestsPassed, "ev-tests"),
            (EvidenceKind::SecretScanClean, "ev-secret"),
            (EvidenceKind::SbomGenerated, "ev-sbom"),
            (EvidenceKind::RollbackVerified, "ev-rollback"),
        ];
        for (kind, id) in kinds {
            let resp = env.svc.handle_uds(
                alice,
                FactoryRequest::EvidenceRegister {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    record_id: id.into(),
                    kind,
                    tool_identity: "ci-tool".into(),
                    build_id: "build-1".into(),
                    artifact_digest: "digest-A".into(),
                    expires_at_ms: expires,
                    source_ref: "evt#1".into(),
                },
            );
            match resp {
                FactoryResponse::Evidence(rec) => {
                    assert_eq!(
                        (
                            rec.record_id.as_str(),
                            rec.kind == kind,
                            rec.tool_identity.as_str(),
                            rec.build_id.as_str(),
                            rec.artifact_digest.as_str(),
                            rec.expires_at_ms,
                            rec.source_ref.as_str(),
                        ),
                        (id, true, "ci-tool", "build-1", "digest-A", expires, "evt#1")
                    );
                    assert!(rec.at_ms > 0);
                }
                other => panic!("预期 Evidence，得到 {other:?}"),
            }
            assert!(env.svc.audits.iter().any(|a| a.allowed
                && a.target == format!("evidence:{id}")
                && a.reason.starts_with(AUDIT_LABEL_EVIDENCE_REGISTERED)));
        }

        // 真证据齐备：六布尔全真、条款签署齐备、无未决冲突 → passed；口径注明不授予合规认证
        let (report_a, evidence_a) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-A");
        let ev = report_a.evidence;
        assert!(
            ev.req_reviewed
                && ev.design_reviewed
                && ev.tests_passed
                && ev.secret_scan_clean
                && ev.sbom_generated
                && ev.rollback_verified,
            "六项登记证据齐备 → 六布尔全真（推导，非提交）"
        );
        assert!(report_a.report.passed && report_a.report.score_pct == 100);
        assert!(report_a.report.missing_items.is_empty());
        assert_eq!(report_a.clauses, vec!["c-5000b-req"]);
        assert!(report_a.missing_clause_proofs.is_empty(), "条款签署摘要匹配且未过期 → 无缺签署");
        assert!(report_a.open_conflicts.is_empty());
        assert!(report_a.passed, "证据齐备 + 条款签署齐备 + 无未决冲突 → 技术资料齐备");
        assert_eq!(report_a.note, READINESS_NOTE);
        assert!(report_a.note.contains("不授予合规认证"));
        assert_eq!(evidence_a.len(), 6, "证据包回列参与核查的六条登记记录");
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.target == "readiness:alpha:proj-a:srs"
            && a.reason.starts_with(AUDIT_LABEL_READINESS_CHECKED)
            && a.reason.contains(READINESS_NOTE)
            && a.reason.contains("passed=true")), "核查结果与口径须入审计");

        // 摘要不匹配路径：换制品摘要后登记证据与签署都不计数 → 六布尔全假 + 条款缺签署
        let (report_b, evidence_b) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-B");
        assert!(evidence_b.is_empty(), "摘要不匹配的登记证据不参与该摘要的核查");
        let b = report_b.evidence;
        assert!(
            !b.req_reviewed && !b.design_reviewed && !b.tests_passed && !b.secret_scan_clean && !b.sbom_generated && !b.rollback_verified,
            "摘要不匹配 → 六布尔全假（不因同空间有记录而计数）"
        );
        assert!(!report_b.passed);
        assert_eq!(report_b.report.missing_items.len(), 6);
        assert_eq!(report_b.missing_clause_proofs, vec!["c-5000b-req"], "签署摘要不匹配 → 条款缺有效签署");
        assert_eq!(report_b.note, READINESS_NOTE);

        // 过期证据登记拒绝（expired 审计 + EINVAL），不得入台账
        let expired_resp = env.svc.handle_uds(
            alice,
            FactoryRequest::EvidenceRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                record_id: "ev-expired".into(),
                kind: EvidenceKind::ReqReview,
                tool_identity: "ci-tool".into(),
                build_id: "build-1".into(),
                artifact_digest: "digest-A".into(),
                expires_at_ms: 1,
                source_ref: "evt#1".into(),
            },
        );
        assert!(
            matches!(&expired_resp, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_EVIDENCE_EXPIRED)),
            "{expired_resp:?}"
        );
        assert!(env.svc.standards.evidence.get("ev-expired").is_none(), "过期证据不得入台账");
        assert!(
            env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "alice"
                && a.target == "evidence:ev-expired"
                && a.reason.starts_with(AUDIT_LABEL_EVIDENCE_EXPIRED)
                && a.reason.contains("拒绝登记")),
            "过期证据拒绝须以 expired 标签入审计"
        );

        // 角色闸门：EndUser 不得登记证据（WorkflowCreate）/ 签署（WorkflowAdvance）
        assert!(matches!(
            env.svc.handle_uds(
                gina,
                FactoryRequest::EvidenceRegister {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    record_id: "ev-gina".into(),
                    kind: EvidenceKind::ReqReview,
                    tool_identity: "ci-tool".into(),
                    build_id: "build-1".into(),
                    artifact_digest: "digest-A".into(),
                    expires_at_ms: expires,
                    source_ref: "evt#1".into(),
                },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        assert!(matches!(
            env.svc.handle_uds(
                gina,
                FactoryRequest::StandardsClauseSignoff {
                    clause_id: "c-5000b-req".into(),
                    digest: "digest-A".into(),
                    valid_until_ms: expires,
                },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        // 无成员 EndUser 不得读别空间证据包（成员层拦截）
        assert!(matches!(
            env.svc.handle_uds(
                gina,
                FactoryRequest::Gjb5000bPackage {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    object_type: "srs".into(),
                    artifact_digest: "digest-A".into(),
                },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));

        // 证据过期路径：短有效期证据在登记时有效（计数），过期后不再计数并回到缺项
        let short_expiry = now_ms() + 600;
        let short = env.svc.handle_uds(
            alice,
            FactoryRequest::EvidenceRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                record_id: "ev-short".into(),
                kind: EvidenceKind::ReqReview,
                tool_identity: "ci-tool".into(),
                build_id: "build-1".into(),
                artifact_digest: "digest-B".into(),
                expires_at_ms: short_expiry,
                source_ref: "evt#2".into(),
            },
        );
        assert!(matches!(&short, FactoryResponse::Evidence(rec) if rec.record_id == "ev-short"), "{short:?}");
        let (report_b1, _) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-B");
        assert!(report_b1.evidence.req_reviewed, "有效期内 ReqReview 证据计真");
        assert!(!report_b1.evidence.tests_passed, "其余五类仍缺失");
        assert!(!report_b1.passed);
        std::thread::sleep(std::time::Duration::from_millis(750));
        let (report_b2, evidence_b2) = package_of(&mut env.svc, alice, "alpha", "proj-a", "srs", "digest-B");
        assert!(!report_b2.evidence.req_reviewed, "过期证据不再计真");
        assert_eq!(report_b2.report.missing_items.len(), 6, "过期证据使该项回到缺项");
        assert!(
            evidence_b2.iter().any(|r| r.record_id == "ev-short"),
            "过期记录仍回列供核对（不计入推导）"
        );

        // 重启（WAL 重放）一致：标准/条款/签署/证据逐字段一致，证据包口径一致
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.standards, env.svc.standards, "重启后标准/条款/签署/证据逐字段一致");
        let (report_a_restarted, _) =
            package_of(&mut restarted, alice, "alpha", "proj-a", "srs", "digest-A");
        assert_eq!(report_a_restarted, report_a, "重启后证据包（digest-A）与重启前一致");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.1 质量证据中心（6.13）：438C 受控导出——授权模板才可导出、结构化导出物
    /// （模板版本/正文/引用清单/可审计缺项清单）、缺项逐项入审计、同输入同导出确定性
    /// 重建、重启（WAL 重放重建）一致。
    #[test]
    fn gjb438c_export_gaps_are_auditable() {
        let mut env = governed_env("gjb438c-export");
        let alice = scoped_caller(1001);
        let carol = scoped_caller(1003);
        let gina = scoped_caller(1007);

        // 模板登记（未授权态）
        let template = match env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsTemplateRegister { template_id: "tpl-srs".into(), version: "2.0".into() },
        ) {
            FactoryResponse::DocTemplate(t) => t,
            other => panic!("预期 DocTemplate，得到 {other:?}"),
        };
        assert_eq!((template.template_id.as_str(), template.version.as_str()), ("tpl-srs", "2.0"));
        assert!(template.authorized.is_none(), "登记为未授权态");

        let input_full = SrsInput {
            work_item_id: "req-a-0001".into(),
            space_id: "proj-a".into(),
            title: "边缘网关软件需求规格说明".into(),
            description: "支持离线推理与断网冷启".into(),
            interfaces: vec!["sensor.read@1".into()],
            acceptance_criteria: vec!["断网冷启 30 秒内完成".into()],
        };

        // 未授权模板拒绝导出（且不产生导出物）
        let unauth = env.svc.handle_uds(
            alice,
            export_438c("exp-unauth", "tpl-srs", "2.0", "digest-D", &input_full, &["req-a-0001"]),
        );
        assert!(
            matches!(&unauth, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("未授权")),
            "{unauth:?}"
        );
        assert!(!env.svc.standards.exports.contains_key("exp-unauth"), "未授权模板不得产生导出物");

        // 授权模板：EndUser 被角色闸门拦截；carol 授权（授权人 = 认证调用方）
        assert!(matches!(
            env.svc.handle_uds(
                gina,
                FactoryRequest::StandardsTemplateAuthorize { template_id: "tpl-srs".into(), version: "2.0".into() },
            ),
            FactoryResponse::Err { code, .. } if code == abi::EPERM
        ));
        let authorized = match env.svc.handle_uds(
            carol,
            FactoryRequest::StandardsTemplateAuthorize { template_id: "tpl-srs".into(), version: "2.0".into() },
        ) {
            FactoryResponse::DocTemplate(t) => t,
            other => panic!("预期 DocTemplate，得到 {other:?}"),
        };
        let auth = authorized.authorized.expect("授权后必须带授权记录");
        assert_eq!(auth.by, "carol");
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.actor == "carol"
            && a.action == Action::ApproveDesignGate
            && a.target == "doc438c:tpl-srs@2.0"));
        // 重复授权拒绝
        let reauth = env.svc.handle_uds(
            carol,
            FactoryRequest::StandardsTemplateAuthorize { template_id: "tpl-srs".into(), version: "2.0".into() },
        );
        assert!(
            matches!(&reauth, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("已授权")),
            "{reauth:?}"
        );

        // 受控标准 + 适用条款（导出缺项清单的条款面来源）
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsRegister {
                    standard_id: "gjb-438c".into(),
                    category: StandardCategory::Gjb,
                    version: "1".into(),
                    organizations: vec!["alpha".into()],
                    spaces: vec!["proj-a".into()],
                    object_types: vec!["srs".into()],
                    source: "src-formal".into(),
                },
            ),
            FactoryResponse::Standard(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsControl { standard_id: "gjb-438c".into(), version: "1".into() },
            ),
            FactoryResponse::Standard(s) if s.controlled()
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsClauseRegister {
                    clause_id: "c-438c-1".into(),
                    standard_id: "gjb-438c".into(),
                    standard_version: "1".into(),
                    topic: "doc-srs".into(),
                    anchor: "a3#2".into(),
                    rule_version: "r1".into(),
                },
            ),
            FactoryResponse::Clause(_)
        ));

        // 输入齐备但适用条款缺有效签署 → 结构化导出物 + 缺项逐项列出 + 审计
        let gapped = match env.svc.handle_uds(
            alice,
            export_438c("exp-full", "tpl-srs", "2.0", "digest-D", &input_full, &["req-a-0001", "ev-1"]),
        ) {
            FactoryResponse::Export438c(e) => e,
            other => panic!("预期 Export438c，得到 {other:?}"),
        };
        assert_eq!(
            (gapped.template_id.as_str(), gapped.template_version.as_str()),
            ("tpl-srs", "2.0")
        );
        assert_eq!(gapped.body, factory_core::compliance::gjb438c_outline(&input_full), "正文复用 gjb438c_outline 语义");
        assert_eq!(gapped.references, vec!["ev-1", "req-a-0001"], "引用清单按字典序升序去重");
        assert_eq!(
            gapped.missing.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec!["clause:c-438c-1"],
            "输入齐备但条款缺签署 → 缺项逐项列出"
        );
        assert!(
            gapped.missing[0].detail.contains("c-438c-1") && gapped.missing[0].detail.contains("缺少有效签署"),
            "{}",
            gapped.missing[0].detail
        );
        assert!(
            env.svc.audits.iter().any(|a| a.allowed
                && a.target == "export438c:exp-full"
                && a.reason.starts_with(AUDIT_LABEL_GJB438C_EXPORTED)
                && a.reason.contains("c-438c-1")
                && a.reason.contains(READINESS_NOTE)),
            "缺项清单须入导出审计"
        );
        // 导出 ID 重复拒绝
        let dup = env.svc.handle_uds(
            alice,
            export_438c("exp-full", "tpl-srs", "2.0", "digest-D", &input_full, &["req-a-0001", "ev-1"]),
        );
        assert!(
            matches!(&dup, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("已存在")),
            "{dup:?}"
        );

        // 条款签署（摘要 digest-D）后重新导出：缺项清零
        let signed = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsClauseSignoff {
                clause_id: "c-438c-1".into(),
                digest: "digest-D".into(),
                valid_until_ms: now_ms() + 3_600_000,
            },
        );
        assert!(matches!(&signed, FactoryResponse::StandardsSignoff(s) if s.signed_by == "alice"), "{signed:?}");
        let clean = match env.svc.handle_uds(
            alice,
            export_438c("exp-clean", "tpl-srs", "2.0", "digest-D", &input_full, &["ev-1", "req-a-0001"]),
        ) {
            FactoryResponse::Export438c(e) => e,
            other => panic!("预期 Export438c，得到 {other:?}"),
        };
        assert!(clean.missing.is_empty(), "签署有效后无缺项: {:?}", clean.missing);
        assert_eq!(clean.body, gapped.body);
        assert_eq!(clean.references, gapped.references, "引用清单排序去重后与输入顺序无关");

        // 输入缺项（接口/验收判据）+ 摘要无签署：缺项清单逐项列出，正文仍按 gjb438c_outline 占位
        let input_gaps = SrsInput {
            work_item_id: "req-a-0002".into(),
            space_id: "proj-a".into(),
            title: "离线打包工具".into(),
            description: "支持断网打包".into(),
            interfaces: vec![],
            acceptance_criteria: vec![],
        };
        let gaps = match env.svc.handle_uds(
            alice,
            export_438c("exp-gaps", "tpl-srs", "2.0", "digest-unsigned", &input_gaps, &["req-a-0002"]),
        ) {
            FactoryResponse::Export438c(e) => e,
            other => panic!("预期 Export438c，得到 {other:?}"),
        };
        assert_eq!(
            gaps.missing.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec!["acceptance_criteria", "clause:c-438c-1", "interfaces"],
            "输入缺项与条款缺签署逐项列出（确定性排序）"
        );
        assert!(
            gaps.body.contains("待补充外部与内部接口清单") && gaps.body.contains("待补充可量化合格性检验判据"),
            "缺项正文仍按 gjb438c_outline 占位：{}",
            gaps.body
        );
        assert!(
            env.svc.audits.iter().any(|a| a.allowed
                && a.target == "export438c:exp-gaps"
                && a.reason.starts_with(AUDIT_LABEL_GJB438C_EXPORTED)
                && a.reason.contains("acceptance_criteria")
                && a.reason.contains("clause:c-438c-1")
                && a.reason.contains("interfaces")
                && a.reason.contains(READINESS_NOTE)),
            "缺项逐项入审计"
        );

        // 同基线重建确定性：同输入同导出（正文/缺项/引用逐项一致）
        let rebuilt = match env.svc.handle_uds(
            alice,
            export_438c("exp-gaps-rebuild", "tpl-srs", "2.0", "digest-unsigned", &input_gaps, &["req-a-0002"]),
        ) {
            FactoryResponse::Export438c(e) => e,
            other => panic!("预期 Export438c，得到 {other:?}"),
        };
        assert_eq!(rebuilt.body, gaps.body, "同输入同导出（正文确定性重建）");
        assert_eq!(rebuilt.missing, gaps.missing, "同输入同缺项清单");
        assert_eq!(rebuilt.references, gaps.references);
        assert_ne!(rebuilt.export_id, gaps.export_id);

        // 导出绑定空间：输入空间与导出空间不一致拒绝
        let mut wrong_space = input_full.clone();
        wrong_space.space_id = "proj-b".into();
        let mismatch = env.svc.handle_uds(
            alice,
            export_438c("exp-mismatch", "tpl-srs", "2.0", "digest-D", &wrong_space, &[]),
        );
        assert!(
            matches!(&mismatch, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("空间")),
            "{mismatch:?}"
        );

        // 重启（WAL 重放）一致：重放由输入确定性重建导出物（内容不随 op 携带），导出物一致
        let restarted = restart_governed(&env);
        assert_eq!(restarted.standards, env.svc.standards, "重启后模板/导出物/条款/签署逐字段一致");
        let replayed_gaps = restarted.standards.exports.get("exp-gaps").expect("重放后导出物在档");
        assert_eq!(replayed_gaps.body, gaps.body, "重放重建正文一致");
        assert_eq!(replayed_gaps.missing, gaps.missing, "重放重建缺项一致");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 一发一收的裸 HTTP 交换：返回（状态行、响应头、响应体）。门户响应必带
    /// Content-Length 且 Connection: close，读到 EOF 即完整。
    fn http_exchange(
        port: u16,
        method: &str,
        path: &str,
        auth: Option<&str>,
        body: &str,
    ) -> (String, String, String) {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).expect("连接 HTTP 门户");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let auth_line = auth.map(|a| format!("Authorization: {a}\r\n")).unwrap_or_default();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_line}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).expect("写请求");
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).expect("读响应");
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, rest) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head.lines().next().unwrap_or("").to_string();
        (status, head.to_string(), rest.to_string())
    }

    /// 修复轮 I-1（6.12/6.13）：HTTP 合规端点必须走证据化闸门——
    /// `POST /api/v1/compliance/gjb5000b` 不接受调用方六布尔（布尔→passed 直通在 HTTP
    /// 不可达），改按登记证据定位符生成证据包（认证 + RBAC + 成员层 + 审计 +
    /// READINESS_NOTE）；`POST /api/v1/compliance/gjb438c` 须在受控（已授权）模板下导出，
    /// 裸 SrsInput 与未授权模板显式拒绝。
    #[test]
    fn compliance_http_endpoints_route_through_evidence_backed_gates() {
        let mut env = governed_env("compliance-http");
        let alice = scoped_caller(1001);

        // 前置（UDS）：受控标准 + 条款 + digest-A 签署 + 六类登记证据
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsRegister {
                    standard_id: "gjb-5000b".into(),
                    category: StandardCategory::Gjb,
                    version: "1".into(),
                    organizations: vec!["alpha".into()],
                    spaces: vec!["proj-a".into()],
                    object_types: vec!["srs".into()],
                    source: "src-formal".into(),
                },
            ),
            FactoryResponse::Standard(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsControl { standard_id: "gjb-5000b".into(), version: "1".into() },
            ),
            FactoryResponse::Standard(s) if s.controlled()
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsClauseRegister {
                    clause_id: "c-5000b-req".into(),
                    standard_id: "gjb-5000b".into(),
                    standard_version: "1".into(),
                    topic: "requirements".into(),
                    anchor: "a5#2".into(),
                    rule_version: "r2".into(),
                },
            ),
            FactoryResponse::Clause(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsClauseSignoff {
                    clause_id: "c-5000b-req".into(),
                    digest: "digest-A".into(),
                    valid_until_ms: now_ms() + 3_600_000,
                },
            ),
            FactoryResponse::StandardsSignoff(_)
        ));
        let expires = now_ms() + 3_600_000;
        for (kind, id) in [
            (EvidenceKind::ReqReview, "ev-req"),
            (EvidenceKind::DesignReview, "ev-design"),
            (EvidenceKind::TestsPassed, "ev-tests"),
            (EvidenceKind::SecretScanClean, "ev-secret"),
            (EvidenceKind::SbomGenerated, "ev-sbom"),
            (EvidenceKind::RollbackVerified, "ev-rollback"),
        ] {
            assert!(
                matches!(
                    env.svc.handle_uds(
                        alice,
                        FactoryRequest::EvidenceRegister {
                            organization: "alpha".into(),
                            space_id: "proj-a".into(),
                            record_id: id.into(),
                            kind,
                            tool_identity: "ci-tool".into(),
                            build_id: "build-1".into(),
                            artifact_digest: "digest-A".into(),
                            expires_at_ms: expires,
                            source_ref: "evt#1".into(),
                        },
                    ),
                    FactoryResponse::Evidence(_)
                ),
                "证据 {id} 登记失败"
            );
        }

        // 前置（UDS）：438C 模板——tpl-locked 登记但未授权；tpl-srs 登记并授权
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsTemplateRegister { template_id: "tpl-locked".into(), version: "1.0".into() },
            ),
            FactoryResponse::DocTemplate(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsTemplateRegister { template_id: "tpl-srs".into(), version: "2.0".into() },
            ),
            FactoryResponse::DocTemplate(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                FactoryRequest::StandardsTemplateAuthorize { template_id: "tpl-srs".into(), version: "2.0".into() },
            ),
            FactoryResponse::DocTemplate(t) if t.authorized.is_some()
        ));

        // 起 HTTP 门户（loopback；spawn_portal_server 同步完成绑定，返回即可连接）
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let shared = std::sync::Arc::new(std::sync::Mutex::new(env.svc));
        crate::http::spawn_portal_server(format!("127.0.0.1:{port}"), shared.clone()).expect("起 HTTP 门户");
        let mut ready = false;
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(ready, "HTTP 门户未就绪");

        // 1) 六布尔直通已废止：全真布尔体 → 400 显式拒绝，不产出任何 passed 判定
        let forged = r#"{"req_reviewed":true,"design_reviewed":true,"tests_passed":true,"secret_scan_clean":true,"sbom_generated":true,"rollback_verified":true}"#;
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb5000b", Some("Bearer alice-token"), forged);
        assert!(status.starts_with("HTTP/1.1 400"), "{status}\n{body}");
        assert!(body.contains("六布尔不能直接准出"), "{body}");
        assert!(
            body.contains("Gjb5000bPackage") || body.contains("登记证据"),
            "拒绝文案须指明证据包替代契约: {body}"
        );
        assert!(!body.contains("\"passed\""), "布尔体不得产出 passed 判定: {body}");

        // 2) 证据包契约（登记证据定位符）端到端：真证据 → 200 + READINESS_NOTE + passed
        let ids = r#"{"organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"digest-A"}"#;
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb5000b", Some("Bearer alice-token"), ids);
        assert!(status.starts_with("HTTP/1.1 200"), "{status}\n{body}");
        assert!(
            body.contains("技术资料齐备性核查") && body.contains("不授予合规认证"),
            "证据包输出须带口径说明: {body}"
        );
        assert!(body.contains("\"passed\": true"), "{body}");
        assert!(
            shared.lock().unwrap().audits.iter().any(|a| a.allowed
                && a.actor == "alice"
                && a.target == "readiness:alpha:proj-a:srs"
                && a.reason.starts_with(AUDIT_LABEL_READINESS_CHECKED)),
            "HTTP 证据包核查须入审计"
        );

        // 3) 推导而非提交：换摘要 → 六项证据不计数，passed=false（缺项回列）
        let ids_b = r#"{"organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"digest-B"}"#;
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb5000b", Some("Bearer alice-token"), ids_b);
        assert!(status.starts_with("HTTP/1.1 200"), "{status}\n{body}");
        assert!(body.contains("\"passed\": false"), "{body}");
        assert!(body.contains("missing_items"), "{body}");

        // 4) 成员层与认证：无成员 EndUser 403；无凭据 401
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb5000b", Some("Bearer gina-token"), ids);
        assert!(status.starts_with("HTTP/1.1 403"), "{status}\n{body}");
        let (status, _, body) = http_exchange(port, "POST", "/api/v1/compliance/gjb5000b", None, ids);
        assert!(status.starts_with("HTTP/1.1 401"), "{status}\n{body}");

        // 5) 438C：裸 SrsInput（无模板标识）显式拒绝，指明受控导出契约
        let bare = serde_json::json!({
            "work_item_id": "req-a-0001",
            "space_id": "proj-a",
            "title": "边缘网关软件需求规格说明",
            "description": "支持离线推理与断网冷启",
            "interfaces": ["sensor.read@1"],
            "acceptance_criteria": ["断网冷启 30 秒内完成"],
        })
        .to_string();
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb438c", Some("Bearer alice-token"), &bare);
        assert!(status.starts_with("HTTP/1.1 400"), "{status}\n{body}");
        assert!(
            body.contains("授权模板") && (body.contains("template_id") || body.contains("export_id")),
            "裸 SrsInput 拒绝文案须指明受控导出契约: {body}"
        );
        assert!(!body.contains("GJB438C 骨架"), "未授权裸导出不得产出骨架正文: {body}");

        // 6) 438C：未授权模板 → 400（core 校验：授权模板才可导出）
        let unauth = serde_json::json!({
            "export_id": "exp-http-unauth",
            "template_id": "tpl-locked",
            "template_version": "1.0",
            "organization": "alpha",
            "space_id": "proj-a",
            "object_type": "srs",
            "artifact_digest": "digest-D",
            "input": {
                "work_item_id": "req-a-0001",
                "space_id": "proj-a",
                "title": "边缘网关软件需求规格说明",
                "description": "支持离线推理与断网冷启",
                "interfaces": ["sensor.read@1"],
                "acceptance_criteria": ["断网冷启 30 秒内完成"],
            },
        })
        .to_string();
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb438c", Some("Bearer alice-token"), &unauth);
        assert!(status.starts_with("HTTP/1.1 400"), "{status}\n{body}");
        assert!(body.contains("未授权"), "{body}");
        assert!(
            shared.lock().unwrap().standards.exports.get("exp-http-unauth").is_none(),
            "未授权模板不得产生导出物"
        );

        // 7) 438C：授权模板 → 200 结构化导出物（正文 + 可审计缺项清单）+ 审计
        let authorized = serde_json::json!({
            "export_id": "exp-http-ok",
            "template_id": "tpl-srs",
            "template_version": "2.0",
            "organization": "alpha",
            "space_id": "proj-a",
            "object_type": "srs",
            "artifact_digest": "digest-D",
            "input": {
                "work_item_id": "req-a-0001",
                "space_id": "proj-a",
                "title": "边缘网关软件需求规格说明",
                "description": "支持离线推理与断网冷启",
                "interfaces": ["sensor.read@1"],
                "acceptance_criteria": ["断网冷启 30 秒内完成"],
            },
            "references": ["req-a-0001"],
        })
        .to_string();
        let (status, _, body) =
            http_exchange(port, "POST", "/api/v1/compliance/gjb438c", Some("Bearer alice-token"), &authorized);
        assert!(status.starts_with("HTTP/1.1 200"), "{status}\n{body}");
        assert!(body.contains("GJB438C 骨架"), "导出物正文复用 gjb438c_outline 语义: {body}");
        assert!(body.contains("missing"), "导出物须带可审计缺项清单: {body}");
        assert!(body.contains("技术资料齐备性"), "缺项明细须带口径词（完整口径在审计）: {body}");
        assert!(
            shared.lock().unwrap().audits.iter().any(|a| a.allowed
                && a.actor == "alice"
                && a.target == "export438c:exp-http-ok"
                && a.reason.starts_with(AUDIT_LABEL_GJB438C_EXPORTED)
                && a.reason.contains(READINESS_NOTE)),
            "HTTP 受控导出须入审计（含完整口径说明）"
        );

        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 09.2 制品来源绑定、签名策略验签与离线规则库过期测试辅助 ——

    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    // 不透明测试标识：RFC 8032 测试向量的固定种子（仅测试用，不是生产密钥）。
    const PROV_SEED_A: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PROV_SEED_B: [u8; 32] = [
        0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e,
        0x0f, 0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8,
        0xa6, 0xfb,
    ];
    fn prov_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn prov_key(seed: &[u8; 32]) -> (String, Ed25519KeyPair) {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
        (prov_hex(pair.public_key().as_ref()), pair)
    }

    fn prov_sign(pair: &Ed25519KeyPair, digest: &str) -> String {
        prov_hex(pair.sign(digest.as_bytes()).as_ref())
    }

    fn prov_tool(vendor: &str) -> FactoryRequest {
        FactoryRequest::ProvenanceToolRegister {
            vendor: vendor.into(),
            tool_id: "scanner".into(),
            version: "1.0".into(),
        }
    }

    fn prov_policy_register(policy_id: &str, algorithm: &str, public_key: &str) -> FactoryRequest {
        prov_policy_register_with_root(policy_id, algorithm, "root-a", public_key)
    }

    fn prov_policy_register_with_root(
        policy_id: &str,
        algorithm: &str,
        root_id: &str,
        public_key: &str,
    ) -> FactoryRequest {
        FactoryRequest::ProvenancePolicyRegister {
            policy_id: policy_id.into(),
            version: "1.0".into(),
            algorithm: algorithm.into(),
            trust_roots: vec![TrustRoot {
                root_id: root_id.into(),
                public_key: public_key.into(),
            }],
            required_signers: vec!["release-signer".into()],
        }
    }

    fn prov_policy_control(policy_id: &str) -> FactoryRequest {
        FactoryRequest::ProvenancePolicyControl {
            policy_id: policy_id.into(),
            version: "1.0".into(),
        }
    }

    fn prov_binding(binding_id: &str, vendor: &str, signer: &str, digest: &str) -> FactoryRequest {
        FactoryRequest::ProvenanceBindingRegister {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            binding_id: binding_id.into(),
            artifact_id: "art-1".into(),
            artifact_digest: digest.into(),
            source_commit: "commit-abc123".into(),
            dependencies: vec![ProvenanceDependency {
                name: "libx".into(),
                version: "1.0".into(),
                digest: "sha256:dep-1".into(),
            }],
            build_env: BuildEnvironment {
                toolchain: "rustc-1.80".into(),
                target: "aarch64-unknown-linux-gnu".into(),
                env_id: "builder-1".into(),
            },
            tool: ToolIdentity {
                vendor: vendor.into(),
                tool_id: "scanner".into(),
                version: "1.0".into(),
            },
            signer: signer.into(),
        }
    }

    fn prov_verify(
        verification_id: &str,
        digest: &str,
        algorithm: &str,
        root: &str,
        signer: &str,
        signature: &str,
    ) -> FactoryRequest {
        prov_verify_under(
            "sigpol-01",
            verification_id,
            digest,
            algorithm,
            root,
            signer,
            signature,
        )
    }

    fn prov_verify_under(
        policy_id: &str,
        verification_id: &str,
        digest: &str,
        algorithm: &str,
        root: &str,
        signer: &str,
        signature: &str,
    ) -> FactoryRequest {
        FactoryRequest::ProvenanceSignatureVerify {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            verification_id: verification_id.into(),
            artifact_digest: digest.into(),
            policy_id: policy_id.into(),
            policy_version: "1.0".into(),
            submission: SignatureSubmission {
                algorithm: algorithm.into(),
                trust_root: root.into(),
                signer: signer.into(),
                signature: signature.into(),
            },
        }
    }

    fn prov_gate(digest: &str, rule_packs: &[&str]) -> FactoryRequest {
        FactoryRequest::ProvenanceReleaseGate {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            rule_packs: rule_packs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn prov_rule_pack(pack_id: &str, version: &str, valid_until_ms: u64) -> FactoryRequest {
        FactoryRequest::ProvenanceRulePackSet {
            pack_id: pack_id.into(),
            version: version.into(),
            valid_until_ms,
        }
    }

    /// 09.2 端到端准备：alice（架构师，proj-a 成员）登记工具、签名策略草稿并受控。
    fn prov_ready(name: &str, vendor: &str) -> (GovEnv, String, Ed25519KeyPair) {
        let mut env = governed_env(name);
        let (public_key, pair) = prov_key(&PROV_SEED_A);
        let alice = scoped_caller(1001);
        assert!(matches!(
            env.svc.handle_uds(alice, prov_tool(vendor)),
            FactoryResponse::ProvenanceTool(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_policy_register("sigpol-01", "ed25519", &public_key)),
            FactoryResponse::SignaturePolicy(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_policy_control("sigpol-01")),
            FactoryResponse::SignaturePolicy(p) if p.controlled()
        ));
        (env, public_key, pair)
    }

    /// 09.2 制品来源端到端：登记→验签→准出（缺证据拒绝、未受控策略/坏签名/错信任根/
    /// 未知算法/未登记规则库拒绝、规则库过期显示并拒绝 `expired`、更新后恢复准出）。
    #[test]
    fn provenance_register_verify_and_release_gate_end_to_end() {
        let mut env = governed_env("prov-e2e");
        let (public_key, pair) = prov_key(&PROV_SEED_A);
        let alice = scoped_caller(1001);
        let digest = "sha256:art-1";
        let signature = prov_sign(&pair, digest);

        // 工具身份登记（2.08：工具身份是数据）；重复登记拒绝
        assert!(matches!(
            env.svc.handle_uds(alice, prov_tool("vendor-a")),
            FactoryResponse::ProvenanceTool(t) if t.key() == "vendor-a/scanner@1.0"
        ));
        let dup_tool = env.svc.handle_uds(alice, prov_tool("vendor-a"));
        assert!(
            matches!(&dup_tool, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "{dup_tool:?}"
        );

        // 未知算法登记签名策略 → 拒绝 + `signature-rejected` 否认审计
        let bad_algo = env.svc.handle_uds(alice, prov_policy_register("sigpol-bad", "rsa-sha256", &public_key));
        assert!(
            matches!(&bad_algo, FactoryResponse::Err { code, message } if *code == abi::EINVAL && message.contains("未知签名算法")),
            "{bad_algo:?}"
        );
        assert!(env.svc.provenance.policies.get("sigpol-bad@1.0").is_none());
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "alice"
            && a.target == "sigpolicy:sigpol-bad@1.0"
            && a.reason.contains(AUDIT_LABEL_SIGNATURE_REJECTED)));

        // 策略登记为草稿；草稿不生效——验签被拒（未受控策略不验签）
        let registered = env.svc.handle_uds(alice, prov_policy_register("sigpol-01", "ed25519", &public_key));
        assert!(
            matches!(&registered, FactoryResponse::SignaturePolicy(p) if !p.controlled()),
            "{registered:?}"
        );
        let draft_verify = env.svc.handle_uds(
            alice,
            prov_verify("ver-draft", digest, "ed25519", "root-a", "release-signer", &signature),
        );
        assert!(
            matches!(&draft_verify, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("未受控")),
            "{draft_verify:?}"
        );
        assert!(env.svc.provenance.verifications.is_empty(), "未受控策略不得入验签档");
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "alice"
            && a.target == "signature:ver-draft"
            && a.reason.starts_with(AUDIT_LABEL_SIGNATURE_REJECTED)));

        // 受控（标准管理员/主管方确认）；重复批准拒绝
        let controlled = env.svc.handle_uds(alice, prov_policy_control("sigpol-01"));
        assert!(
            matches!(&controlled, FactoryResponse::SignaturePolicy(p) if p.controlled()),
            "{controlled:?}"
        );
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.reason.starts_with(AUDIT_LABEL_SIGPOLICY_CONTROLLED)
            && a.reason.contains("sigpol-01@1.0")));
        let dup_control = env.svc.handle_uds(alice, prov_policy_control("sigpol-01"));
        assert!(
            matches!(&dup_control, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "{dup_control:?}"
        );

        // 未经验证的签名保持拒绝：坏签名 / 未知算法 / 信任根未受控 / 签发者不在策略内
        let bad_sig = "00".repeat(64);
        for (verification_id, algorithm, root, signer, sig) in [
            ("ver-bad", "ed25519", "root-a", "release-signer", bad_sig.clone()),
            ("ver-algo", "rsa-sha256", "root-a", "release-signer", signature.clone()),
            ("ver-root", "ed25519", "root-off-policy", "release-signer", signature.clone()),
            ("ver-signer", "ed25519", "root-a", "mallory", signature.clone()),
        ] {
            let rejected = env.svc.handle_uds(
                alice,
                prov_verify(verification_id, digest, algorithm, root, signer, &sig),
            );
            assert!(
                matches!(&rejected, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
                "{verification_id}: {rejected:?}"
            );
            assert!(env.svc.audits.iter().any(|a| !a.allowed
                && a.actor == "alice"
                && a.target == format!("signature:{verification_id}")
                && a.reason.starts_with(AUDIT_LABEL_SIGNATURE_REJECTED)));
        }
        assert!(
            env.svc.provenance.verifications.is_empty(),
            "任一验签不满足都不得入档（未经验证的签名保持拒绝）"
        );

        // 规则库：登记时已过期拒绝（`expired`）；有效登记可查、过期标志可见
        let valid_until = now_ms() + 3_600_000;
        let expired_register = env.svc.handle_uds(alice, prov_rule_pack("rp-old", "1", now_ms() - 1));
        assert!(
            matches!(&expired_register, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED)),
            "{expired_register:?}"
        );
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.reason.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED)
            && a.target == "rulepack:rp-old@1"));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_rule_pack("rp-offline", "1", valid_until)),
            FactoryResponse::RulePack(_)
        ));

        // 来源绑定登记：七项齐全，首次绑定无变更记录
        let bound = env.svc.handle_uds(alice, prov_binding("bind-1", "vendor-a", "release-signer", digest));
        assert!(
            matches!(&bound, FactoryResponse::ProvenanceBound { binding, changes }
                if binding.artifact_digest == digest && changes.is_empty()),
            "{bound:?}"
        );
        // 同一（组织/空间/摘要）重复绑定拒绝
        let dup_bound = env.svc.handle_uds(alice, prov_binding("bind-2", "vendor-a", "release-signer", digest));
        assert!(
            matches!(&dup_bound, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "{dup_bound:?}"
        );
        // 工具身份未登记拒绝（工具身份须先登记后引用）
        let unregistered_tool = env.svc.handle_uds(
            alice,
            prov_binding("bind-x", "vendor-z", "release-signer", "sha256:art-x"),
        );
        assert!(
            matches!(&unregistered_tool, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("未登记")),
            "{unregistered_tool:?}"
        );

        // 已绑定但未验签：缺项逐项列出（仅 signature_verification），阻断
        let unverified = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-offline@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!unverified.passed, "未验签不得准出");
        assert!(unverified.binding.is_some());
        assert!(!unverified.signature_verified);
        assert_eq!(
            unverified.gaps.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec!["signature_verification"]
        );

        // 缺证据拒绝：未绑定制品 → 七项绑定缺项 + 签名缺项逐项列出，passed=false
        let unbound = match env.svc.handle_uds(alice, prov_gate("sha256:unbound", &["rp-offline@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!unbound.passed, "证据缺失不准出");
        assert!(unbound.binding.is_none());
        assert_eq!(
            unbound.gaps.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec![
                "binding:artifact_digest",
                "binding:source_commit",
                "binding:dependencies",
                "binding:build_env",
                "binding:tool_identity",
                "binding:signer",
                "binding:revocation_status",
                "signature_verification",
            ]
        );
        assert!(unbound.gaps.iter().all(|g| g.waived_by.is_none()));
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.actor == "alice"
            && a.target == "release:alpha:proj-a:sha256:unbound"
            && a.reason.contains("passed=false")));

        // 验签通过入档（策略签名者/算法/信任根回执）；准出随即通过
        let verified = env.svc.handle_uds(
            alice,
            prov_verify("ver-1", digest, "ed25519", "root-a", "release-signer", &signature),
        );
        assert!(
            matches!(&verified, FactoryResponse::SignatureVerification(v)
                if v.policy == "sigpol-01@1.0" && v.algorithm == SignatureAlgorithm::Ed25519
                    && v.trust_root == "root-a" && v.signer == "release-signer"),
            "{verified:?}"
        );
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.reason.starts_with(AUDIT_LABEL_SIGNATURE_VERIFIED)
            && a.target == "signature:ver-1"));
        let passed = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-offline@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(passed.passed, "七项齐全+未撤销+签名已验证+规则库未过期 → 准出：{passed:?}");
        assert!(passed.gaps.is_empty());
        assert!(passed.signature_verified && !passed.signer_revoked);
        assert_eq!(passed.rule_packs.len(), 1);
        assert!(!passed.rule_packs[0].expired);

        // 规则库不存在 → 准出被拒
        let missing_pack = env.svc.handle_uds(alice, prov_gate(digest, &["rp-missing@1"]));
        assert!(
            matches!(&missing_pack, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("规则库不存在")),
            "{missing_pack:?}"
        );

        // 离线规则库过期：查询面显示 expired，要求新鲜证据的准出被拒（`expired`），错误含
        // 规则库 ID 与有效期时间
        let short_until = now_ms() + 300;
        assert!(matches!(
            env.svc.handle_uds(alice, prov_rule_pack("rp-short", "1", short_until)),
            FactoryResponse::RulePack(_)
        ));
        std::thread::sleep(std::time::Duration::from_millis(350));
        let listing = match env.svc.handle_uds(alice, FactoryRequest::ProvenanceRulePackList) {
            FactoryResponse::RulePacks(v) => v,
            other => panic!("预期 RulePacks，得到 {other:?}"),
        };
        let short_status = listing
            .iter()
            .find(|p| p.pack_id == "rp-short")
            .expect("规则库查询面须列出");
        assert!(short_status.expired, "过期规则库在查询面须显示 expired");
        assert_eq!(short_status.valid_until_ms, short_until);
        assert!(listing.iter().find(|p| p.pack_id == "rp-offline").is_some_and(|p| !p.expired));

        let expired_gate = env.svc.handle_uds(alice, prov_gate(digest, &["rp-short@1"]));
        let expired_reason = match &expired_gate {
            FactoryResponse::Err { code, message } => {
                assert_eq!(*code, abi::EINVAL, "{expired_gate:?}");
                assert!(message.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED), "{message}");
                assert!(message.contains("rp-short@1"), "错误须含规则库 ID: {message}");
                assert!(
                    message.contains(&short_until.to_string()),
                    "错误须含过期时间: {message}"
                );
                message.clone()
            }
            other => panic!("预期 Err，得到 {other:?}"),
        };
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "alice"
            && a.target == format!("release:alpha:proj-a:{digest}")
            && a.reason.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED)
            && a.reason == expired_reason));

        // 更新规则库后恢复准出（须先更新规则库再准出）
        assert!(matches!(
            env.svc.handle_uds(alice, prov_rule_pack("rp-short", "2", now_ms() + 3_600_000)),
            FactoryResponse::RulePack(_)
        ));
        let renewed = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-short@2"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(renewed.passed, "更新规则库后准出恢复：{renewed:?}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.2 新变体角色闸门：EndUser 全写变体 EPERM；Developer 不能受控/撤销/例外审批；
    /// 外组织成员拦截（成员层）；读查询走只读可达性。
    #[test]
    fn provenance_variants_enforce_roles_and_membership_scope() {
        let (mut env, public_key, pair) = prov_ready("prov-roles", "vendor-a");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002);
        let erin = scoped_caller(1005);
        let gina = scoped_caller(1007);
        let digest = "sha256:art-1";
        let signature = prov_sign(&pair, digest);
        assert!(matches!(
            env.svc.handle_uds(alice, prov_binding("bind-1", "vendor-a", "release-signer", digest)),
            FactoryResponse::ProvenanceBound { .. }
        ));

        // EndUser：全部写变体 EPERM 并入否认审计
        let gina_writes = vec![
            prov_tool("vendor-g"),
            prov_policy_register("sigpol-g", "ed25519", &public_key),
            prov_policy_control("sigpol-01"),
            prov_binding("bind-g", "vendor-a", "release-signer", "sha256:art-g"),
            prov_verify("ver-g", digest, "ed25519", "root-a", "release-signer", &signature),
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "x".into(),
            },
            FactoryRequest::ProvenanceSignerReinstate {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                basis: "x".into(),
            },
            prov_rule_pack("rp-g", "1", now_ms() + 3_600_000),
            FactoryRequest::ProvenanceExceptionRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                exception_id: "exc-g".into(),
                artifact_digest: digest.into(),
                requirement: "binding:source_commit".into(),
                reason: "x".into(),
                valid_until_ms: now_ms() + 3_600_000,
            },
        ];
        for request in gina_writes {
            let before = env.svc.audits.len();
            let denied = env.svc.handle_uds(gina, request);
            assert!(
                matches!(&denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
                "{denied:?}"
            );
            assert!(
                env.svc.audits.len() > before
                    && env.svc.audits.last().is_some_and(|a| !a.allowed && a.actor == "gina"),
                "角色拒绝须入否认审计"
            );
        }
        assert!(env.svc.provenance.tools.len() == 1, "角色拒绝不得落工具身份");
        assert!(env.svc.provenance.verifications.is_empty());
        // EndUser 只读可达：规则库查询可用；带空间的准出核查被成员层拦截（无可见域）
        assert!(matches!(
            env.svc.handle_uds(gina, FactoryRequest::ProvenanceRulePackList),
            FactoryResponse::RulePacks(_)
        ));
        let gina_gate = env.svc.handle_uds(gina, prov_gate(digest, &[]));
        assert!(
            matches!(&gina_gate, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{gina_gate:?}"
        );

        // Developer（proj-a 成员 erin）：创建/推进/只读可达；批准类动作 EPERM
        assert!(matches!(
            env.svc.handle_uds(erin, prov_binding("bind-e", "vendor-a", "release-signer", "sha256:art-e")),
            FactoryResponse::ProvenanceBound { .. }
        ));
        for request in [
            prov_policy_control("sigpol-01"),
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "x".into(),
            },
            FactoryRequest::ProvenanceExceptionRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                exception_id: "exc-e".into(),
                artifact_digest: "sha256:art-e".into(),
                requirement: "binding:source_commit".into(),
                reason: "x".into(),
                valid_until_ms: now_ms() + 3_600_000,
            },
        ] {
            let denied = env.svc.handle_uds(erin, request);
            assert!(
                matches!(&denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
                "{denied:?}"
            );
        }
        // 推进类放行（验签走到校验层：坏签名 → EINVAL 而非 EPERM）
        let erin_verify = env.svc.handle_uds(
            erin,
            prov_verify("ver-e", "sha256:art-e", "ed25519", "root-a", "release-signer", &"00".repeat(64)),
        );
        assert!(
            matches!(&erin_verify, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "Developer 有 WorkflowAdvance，应到校验层才拒: {erin_verify:?}"
        );
        assert!(matches!(
            env.svc.handle_uds(erin, prov_rule_pack("rp-e", "1", now_ms() + 3_600_000)),
            FactoryResponse::RulePack(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(erin, prov_gate("sha256:art-e", &["rp-e@1"])),
            FactoryResponse::ProvenanceReport(_)
        ));

        // 外组织成员（bob ∈ beta/proj-b）：带空间变体被成员层拦截；本组织空间可读核查
        let bob_bind = env.svc.handle_uds(
            bob,
            prov_binding("bind-b", "vendor-a", "release-signer", "sha256:art-b"),
        );
        assert!(
            matches!(&bob_bind, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{bob_bind:?}"
        );
        let bob_gate = env.svc.handle_uds(bob, prov_gate(digest, &[]));
        assert!(
            matches!(&bob_gate, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{bob_gate:?}"
        );
        let bob_own = env.svc.handle_uds(
            bob,
            FactoryRequest::ProvenanceReleaseGate {
                organization: "beta".into(),
                space_id: "proj-b".into(),
                artifact_digest: "sha256:art-b".into(),
                rule_packs: vec![],
            },
        );
        assert!(
            matches!(&bob_own, FactoryResponse::ProvenanceReport(r) if !r.passed && r.gaps.len() == 8),
            "{bob_own:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.2 签发者撤销：撤销后历史验签/证据失效（准出阻断、再验签拒绝）；恢复保留撤销
    /// 历史，旧验签不复活，须重新审签（重新审签保留历史版本）。
    #[test]
    fn revoked_signer_invalidates_history_and_requires_fresh_verification() {
        let (mut env, _public_key, pair) = prov_ready("prov-revoke", "vendor-a");
        let alice = scoped_caller(1001);
        let digest = "sha256:art-rev";
        let signature = prov_sign(&pair, digest);
        let valid_until = now_ms() + 3_600_000;
        assert!(matches!(
            env.svc.handle_uds(alice, prov_binding("bind-1", "vendor-a", "release-signer", digest)),
            FactoryResponse::ProvenanceBound { .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_rule_pack("rp-1", "1", valid_until)),
            FactoryResponse::RulePack(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_verify("ver-1", digest, "ed25519", "root-a", "release-signer", &signature),
            ),
            FactoryResponse::SignatureVerification(_)
        ));
        let passed_before = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(passed_before.passed, "{passed_before:?}");

        // 撤销签发者（批准类动作）：历史签名不再有效
        std::thread::sleep(std::time::Duration::from_millis(3));
        let revoked = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "key-compromise".into(),
            },
        );
        assert!(
            matches!(&revoked, FactoryResponse::SignerRevocation(r)
                if r.action == SignerRevocationAction::Revoke && r.by == "alice"),
            "{revoked:?}"
        );
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.actor == "alice"
            && a.target == "signer:alpha:release-signer"
            && a.reason.starts_with(AUDIT_LABEL_SIGNER_REVOKED)));
        // 重复撤销拒绝
        let dup_revoke = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "again".into(),
            },
        );
        assert!(
            matches!(&dup_revoke, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("已处于撤销态")),
            "{dup_revoke:?}"
        );

        // 撤销后：准出以撤销缺项阻断；再验签被拒（撤销态参与验签判定）
        let after_revoke = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!after_revoke.passed, "撤销后不得准出");
        assert!(after_revoke.signer_revoked);
        assert!(!after_revoke.signature_verified, "撤销使历史验签失效");
        assert_eq!(
            after_revoke.gaps.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec!["binding:revocation_status", "signature_verification"]
        );
        assert!(after_revoke.gaps.iter().all(|g| g.waived_by.is_none()));
        let verify_after_revoke = env.svc.handle_uds(
            alice,
            prov_verify("ver-2", digest, "ed25519", "root-a", "release-signer", &signature),
        );
        assert!(
            matches!(&verify_after_revoke, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("撤销") && message.contains("召回")),
            "{verify_after_revoke:?}"
        );
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "alice"
            && a.target == "signature:ver-2"
            && a.reason.starts_with(AUDIT_LABEL_SIGNATURE_REJECTED)));

        // 恢复签发者（归档 `reviewed` 语义的数据面）：撤销历史保留，旧验签不复活
        std::thread::sleep(std::time::Duration::from_millis(3));
        let reinstated = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceSignerReinstate {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                basis: "re-reviewed".into(),
            },
        );
        assert!(
            matches!(&reinstated, FactoryResponse::SignerRevocation(r)
                if r.action == SignerRevocationAction::Reinstate),
            "{reinstated:?}"
        );
        assert!(env.svc.audits.iter().any(|a| a.allowed
            && a.target == "signer:alpha:release-signer"
            && a.reason.starts_with(AUDIT_LABEL_PROVENANCE_REVIEWED)));
        assert_eq!(env.svc.provenance.signer_revocations.len(), 2, "撤销台账历史保留");
        assert!(env.svc.provenance.signer_revocations.iter().any(|r| r.action == SignerRevocationAction::Revoke));
        let after_reinstate = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!after_reinstate.passed, "旧验签不因恢复而复活");
        assert!(!after_reinstate.signer_revoked);
        assert!(!after_reinstate.signature_verified);
        assert_eq!(
            after_reinstate.gaps.iter().map(|g| g.requirement.as_str()).collect::<Vec<_>>(),
            vec!["signature_verification"]
        );

        // 重新审签（I-3）：恢复后同一份旧签名字节被永久召回——换新验签 ID 也不得复活
        std::thread::sleep(std::time::Duration::from_millis(3));
        let recalled = env.svc.handle_uds(
            alice,
            prov_verify("ver-3", digest, "ed25519", "root-a", "release-signer", &signature),
        );
        assert!(
            matches!(&recalled, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("召回")),
            "{recalled:?}"
        );
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "alice"
            && a.target == "signature:ver-3"
            && a.reason.starts_with(AUDIT_LABEL_SIGNATURE_REJECTED)));
        let still_blocked = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!still_blocked.passed, "被召回的旧签名不得准出");

        // 换发新密钥（策略新版本只信任新根）后的**新签名**才可重新审签；历史验签版本保留
        let (public_b, pair_b) = prov_key(&PROV_SEED_B);
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_policy_register_with_root("sigpol-02", "ed25519", "root-b", &public_b),
            ),
            FactoryResponse::SignaturePolicy(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_policy_control("sigpol-02")),
            FactoryResponse::SignaturePolicy(p) if p.controlled()
        ));
        let fresh = env.svc.handle_uds(
            alice,
            prov_verify_under(
                "sigpol-02",
                "ver-4",
                digest,
                "ed25519",
                "root-b",
                "release-signer",
                &prov_sign(&pair_b, digest),
            ),
        );
        assert!(
            matches!(&fresh, FactoryResponse::SignatureVerification(v) if v.verification_id == "ver-4"),
            "{fresh:?}"
        );
        let ids: Vec<&str> = env
            .svc
            .provenance
            .verifications
            .iter()
            .map(|v| v.verification_id.as_str())
            .collect();
        assert_eq!(ids, vec!["ver-1", "ver-4"], "重新审签保留历史验签版本");
        // 旧签名字节在换发后仍被召回（召回是永久的）
        let recalled_again = env.svc.handle_uds(
            alice,
            prov_verify_under("sigpol-02", "ver-5", digest, "ed25519", "root-b", "release-signer", &signature),
        );
        assert!(
            matches!(&recalled_again, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("召回")),
            "{recalled_again:?}"
        );
        let passed_again = match env.svc.handle_uds(alice, prov_gate(digest, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(passed_again.passed, "新签名重新审签后准出恢复：{passed_again:?}");
        assert!(passed_again.signature_verified && !passed_again.signer_revoked);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.2 例外期限：未过期例外豁免绑定期限类缺项（只豁免所报那一项，其余仍阻断），
    /// 过期后不再豁免并注明；撤销状态与签名验证不可豁免。
    #[test]
    fn exception_waives_binding_gap_until_deadline_and_expired_does_not_waive() {
        let mut env = governed_env("prov-exception");
        let alice = scoped_caller(1001);
        let digest = "sha256:art-exc";

        // 未绑定 → 8 项缺项（7 绑定 + 签名）
        let baseline = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert_eq!(baseline.gaps.len(), 8);
        assert!(!baseline.passed);

        // 不可豁免项（撤销状态 / 签名验证）→ 登记拒绝
        for requirement in ["signature_verification", "binding:revocation_status"] {
            let denied = env.svc.handle_uds(
                alice,
                FactoryRequest::ProvenanceExceptionRegister {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    exception_id: format!("exc-{}", requirement.replace(':', "-")),
                    artifact_digest: digest.into(),
                    requirement: requirement.into(),
                    reason: "try-waive".into(),
                    valid_until_ms: now_ms() + 3_600_000,
                },
            );
            assert!(
                matches!(&denied, FactoryResponse::Err { code, message }
                    if *code == abi::EINVAL && message.contains("不可豁免")),
                "{requirement}: {denied:?}"
            );
        }
        // 登记时已过期 → 拒绝（`expired`）
        let born_expired = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceExceptionRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                exception_id: "exc-old".into(),
                artifact_digest: digest.into(),
                requirement: "binding:source_commit".into(),
                reason: "legacy".into(),
                valid_until_ms: now_ms() - 1,
            },
        );
        assert!(
            matches!(&born_expired, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED)),
            "{born_expired:?}"
        );
        assert!(env.svc.provenance.exceptions.is_empty());

        // 未过期例外：只豁免 binding:source_commit，其余 7 项仍阻断
        // （期限留足余量，避免并行测试调度抖动让未过期窗口在核查前就流逝）
        let deadline = now_ms() + 600;
        let approved = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceExceptionRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                exception_id: "exc-1".into(),
                artifact_digest: digest.into(),
                requirement: "binding:source_commit".into(),
                reason: "legacy-import".into(),
                valid_until_ms: deadline,
            },
        );
        assert!(
            matches!(&approved, FactoryResponse::ProvenanceException(e)
                if e.exception_id == "exc-1" && e.approved_by == "alice" && e.valid_until_ms == deadline),
            "{approved:?}"
        );
        let waived = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!waived.passed, "其余缺项未豁免，仍阻断");
        assert_eq!(waived.gaps.len(), 8);
        let source_gap = waived
            .gaps
            .iter()
            .find(|g| g.requirement == "binding:source_commit")
            .unwrap();
        assert_eq!(
            source_gap.waived_by.as_ref().map(|w| (w.exception_id.as_str(), w.valid_until_ms)),
            Some(("exc-1", deadline))
        );
        assert_eq!(
            waived.gaps.iter().filter(|g| g.waived_by.is_none()).count(),
            7
        );

        // 例外过期后不再豁免（过期不豁免），缺项详情注明已过期
        std::thread::sleep(std::time::Duration::from_millis(650));
        let after_deadline = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!after_deadline.passed);
        let expired_gap = after_deadline
            .gaps
            .iter()
            .find(|g| g.requirement == "binding:source_commit")
            .unwrap();
        assert!(expired_gap.waived_by.is_none(), "过期例外不豁免");
        assert!(expired_gap.detail.contains("已过期"), "{:?}", expired_gap.detail);
        assert_eq!(
            after_deadline.gaps.iter().filter(|g| g.waived_by.is_none()).count(),
            8
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.2 工具替换一致性（2.08 P0）：同一请求序列在两种工具身份（不同 vendor）下
    /// 响应同构、错误码相同、审计形态相同——判定路径不对任何 vendor 特判。
    #[test]
    fn tool_replacement_keeps_responses_error_codes_and_audit_shape_identical() {
        let valid_until = now_ms() + 3_600_000;
        let (responses_a, audits_a) = prov_parity_run("prov-parity-a", "vendor-a", valid_until);
        let (responses_b, audits_b) = prov_parity_run("prov-parity-b", "vendor-b", valid_until);
        assert_eq!(responses_a, responses_b, "两种工具身份下响应与错误码须同构");
        assert_eq!(audits_a, audits_b, "两种工具身份下审计形态须一致");
        // 固定格校验：角色拒绝 EPERM、成功登记、门禁 passed=true、撤销后 passed=false
        assert!(responses_a[0].starts_with(&format!("err:{}:", abi::EPERM)), "{:?}", responses_a[0]);
        assert!(responses_a[1].starts_with("tool:VENDOR/scanner@1.0"), "{:?}", responses_a[1]);
        assert!(responses_a.iter().any(|r| r.starts_with("report:passed=true")), "{responses_a:?}");
        assert!(
            responses_a.last().is_some_and(|r| r.starts_with("report:passed=false") && r.contains("revoked=true")),
            "{responses_a:?}"
        );
    }

    /// 工具替换 parity 的单侧运行：同一请求序列，返回归一化响应与归一化审计。
    fn prov_parity_run(name: &str, vendor: &str, valid_until: u64) -> (Vec<String>, Vec<String>) {
        let mut env = governed_env(name);
        let alice = scoped_caller(1001);
        let gina = scoped_caller(1007);
        let (_public_key, pair) = prov_key(&PROV_SEED_A);
        let digest = "sha256:art-parity";
        let signature = prov_sign(&pair, digest);
        let normalize = |text: &str| text.replace(vendor, "VENDOR");
        let shape = |resp: &FactoryResponse| -> String {
            match resp {
                FactoryResponse::ProvenanceTool(t) => format!("tool:{}", t.key()),
                FactoryResponse::SignaturePolicy(p) => format!(
                    "policy:{}@{}:{:?}:roots={}:signers={:?}:controlled={}",
                    p.policy_id,
                    p.version,
                    p.algorithm,
                    p.trust_roots.len(),
                    p.required_signers,
                    p.controlled()
                ),
                FactoryResponse::ProvenanceBound { binding, changes } => format!(
                    "bound:{}:{}:{}:{}:{}:{}:changes={}",
                    binding.binding_id,
                    binding.artifact_digest,
                    binding.source_commit,
                    binding.tool.key(),
                    binding.signer,
                    binding.build_env.env_id,
                    changes.len()
                ),
                FactoryResponse::SignatureVerification(v) => format!(
                    "verify:{}:{}:{}:{}",
                    v.verification_id,
                    v.policy,
                    v.algorithm.as_label(),
                    v.signer
                ),
                FactoryResponse::SignerRevocation(r) => {
                    format!("revocation:{}:{}:{}", r.organization, r.signer, r.action.as_label())
                }
                FactoryResponse::RulePack(p) => {
                    format!("rulepack:{}@{}:{}", p.pack_id, p.version, p.valid_until_ms)
                }
                FactoryResponse::ProvenanceReport(report) => format!(
                    "report:passed={}:verified={}:revoked={}:gaps={:?}:packs={:?}",
                    report.passed,
                    report.signature_verified,
                    report.signer_revoked,
                    report.gaps.iter().map(|g| g.requirement.clone()).collect::<Vec<_>>(),
                    report.rule_packs.iter().map(|p| (p.pack_id.clone(), p.expired)).collect::<Vec<_>>()
                ),
                FactoryResponse::Err { code, message } => format!("err:{code}:{message}"),
                other => format!("other:{other:?}"),
            }
        };
        let mut steps: Vec<FactoryRequest> = vec![
            prov_tool(vendor),
            prov_tool(vendor),
            prov_policy_register("sigpol-01", "ed25519", &_public_key),
            prov_policy_control("sigpol-01"),
            prov_binding("bind-1", vendor, "release-signer", digest),
            prov_binding("bind-2", vendor, "release-signer", digest),
            prov_verify("ver-1", digest, "ed25519", "root-a", "release-signer", &signature),
            prov_rule_pack("rp-1", "1", valid_until),
            prov_gate(digest, &["rp-1@1"]),
            prov_gate("sha256:art-unbound", &["rp-1@1"]),
            prov_gate(digest, &["rp-none@1"]),
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "parity".into(),
            },
            prov_gate(digest, &["rp-1@1"]),
        ];
        // 先以 EndUser 身份发同样的登记请求（角色闸门 EPERM），再以 alice 跑完整序列
        let mut responses = Vec::new();
        let mut requests = vec![prov_tool(vendor)];
        requests.append(&mut steps);
        for (index, request) in requests.into_iter().enumerate() {
            let caller = if index == 0 { gina } else { alice };
            let response = env.svc.handle_uds(caller, request);
            responses.push(normalize(&shape(&response)));
        }
        let audits = env
            .svc
            .audits
            .iter()
            .map(|a| {
                normalize(&format!(
                    "{:?}|{}|{:?}|{}|{}|{}",
                    a.actor_role, a.actor, a.action, a.target, a.allowed, a.reason
                ))
            })
            .collect();
        let _ = std::fs::remove_dir_all(&env.dir);
        (responses, audits)
    }

    /// 09.2 4.03 变更可验审计：同制品提交/依赖/环境/工具/签发者任一变化落变更记录并逐条
    /// 入审计，可由来源摘要复核；且 WAL 重放后状态一致（重启后准出与变更轨迹不变）。
    #[test]
    fn provenance_changes_are_audited_reviewable_and_survive_restart() {
        let (mut env, _public_key, pair) = prov_ready("prov-changes", "vendor-a");
        let alice = scoped_caller(1001);
        let digest_old = "sha256:art-v1";
        let digest_new = "sha256:art-v2";
        let valid_until = now_ms() + 3_600_000;
        assert!(matches!(
            env.svc.handle_uds(alice, prov_rule_pack("rp-1", "1", valid_until)),
            FactoryResponse::RulePack(_)
        ));
        // 工具替换：先登记第二供应商工具身份（同 tool_id/版本，不同 vendor）
        assert!(matches!(
            env.svc.handle_uds(alice, prov_tool("vendor-b")),
            FactoryResponse::ProvenanceTool(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_binding("bind-1", "vendor-a", "release-signer", digest_old)),
            FactoryResponse::ProvenanceBound { changes, .. } if changes.is_empty()
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_verify("ver-old", digest_old, "ed25519", "root-a", "release-signer", &prov_sign(&pair, digest_old)),
            ),
            FactoryResponse::SignatureVerification(_)
        ));

        // 同一制品的新绑定：工具身份替换 + 源提交 + 构建环境变化 → 逐面变更记录
        let changed = FactoryRequest::ProvenanceBindingRegister {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            binding_id: "bind-2".into(),
            artifact_id: "art-1".into(),
            artifact_digest: digest_new.into(),
            source_commit: "commit-def456".into(),
            dependencies: vec![ProvenanceDependency {
                name: "libx".into(),
                version: "1.0".into(),
                digest: "sha256:dep-1".into(),
            }],
            build_env: BuildEnvironment {
                toolchain: "rustc-1.80".into(),
                target: "aarch64-unknown-linux-gnu".into(),
                env_id: "builder-2".into(),
            },
            tool: ToolIdentity {
                vendor: "vendor-b".into(),
                tool_id: "scanner".into(),
                version: "1.0".into(),
            },
            signer: "release-signer".into(),
        };
        let bound = env.svc.handle_uds(alice, changed);
        let changes = match bound {
            FactoryResponse::ProvenanceBound { changes, .. } => changes,
            other => panic!("预期 ProvenanceBound，得到 {other:?}"),
        };
        let fields: Vec<&str> = changes.iter().map(|c| c.field.as_label()).collect();
        assert_eq!(fields, vec!["source_commit", "build_env", "tool"], "变更面逐项记录（依赖/签发者未变不落）");
        assert!(changes.iter().all(|c| c.previous_digest == digest_old && c.artifact_digest == digest_new));
        assert!(changes.iter().any(|c| c.change_id == "bind-2#tool" && c.detail.contains("vendor-b/scanner@1.0")));
        // 逐条变更入审计（4.03），可由来源摘要复核
        for change in &changes {
            assert!(
                env.svc.audits.iter().any(|a| a.allowed
                    && a.actor == "alice"
                    && a.target == format!("provenance:{}", change.change_id)
                    && a.reason.starts_with(AUDIT_LABEL_PROVENANCE_EVIDENCE)
                    && a.reason.contains(&digest_new)),
                "变更 {} 须入审计",
                change.change_id
            );
        }
        // 在 provenance 上按摘要复核
        let reviewed: Vec<&str> = env
            .svc
            .provenance
            .changes_for_digest(digest_new)
            .iter()
            .map(|c| c.change_id.as_str())
            .collect();
        assert_eq!(reviewed, vec!["bind-2#source_commit", "bind-2#build_env", "bind-2#tool"]);

        // 重启（WAL 重放）：provenance 状态逐字段一致；准出报告与变更轨迹不变
        let state_before = env.svc.provenance.clone();
        let report_before = match env.svc.handle_uds(alice, prov_gate(digest_old, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.provenance, state_before, "WAL 重放后 provenance 状态须一致");
        let report_after = match restarted.handle_uds(alice, prov_gate(digest_old, &["rp-1@1"])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert_eq!(report_after, report_before, "重启后准出核查结论与变更轨迹一致");
        assert!(report_after.passed);
        assert_eq!(
            report_after.changes.iter().map(|c| c.change_id.clone()).collect::<Vec<_>>(),
            vec!["bind-2#source_commit", "bind-2#build_env", "bind-2#tool"]
        );
        // 重放路径同校验：重启后重复登记仍被拒（摘要重复绑定 / 重复受控）
        let dup_bind = restarted.handle_uds(
            alice,
            prov_binding("bind-3", "vendor-a", "release-signer", digest_old),
        );
        assert!(
            matches!(&dup_bind, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "{dup_bind:?}"
        );
        let dup_control = restarted.handle_uds(alice, prov_policy_control("sigpol-01"));
        assert!(
            matches!(&dup_control, FactoryResponse::Err { code, .. } if *code == abi::EINVAL),
            "{dup_control:?}"
        );
        // 重启后规则库过期仍可见、准出仍拒
        let short_until = now_ms() + 300;
        assert!(matches!(
            restarted.handle_uds(alice, prov_rule_pack("rp-short", "1", short_until)),
            FactoryResponse::RulePack(_)
        ));
        std::thread::sleep(std::time::Duration::from_millis(350));
        let listing = match restarted.handle_uds(alice, FactoryRequest::ProvenanceRulePackList) {
            FactoryResponse::RulePacks(v) => v,
            other => panic!("预期 RulePacks，得到 {other:?}"),
        };
        assert!(listing.iter().any(|p| p.pack_id == "rp-short" && p.expired));
        let expired_gate = restarted.handle_uds(alice, prov_gate(digest_old, &["rp-short@1"]));
        assert!(
            matches!(&expired_gate, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL
                    && message.starts_with(AUDIT_LABEL_PROVENANCE_EXPIRED)
                    && message.contains("rp-short@1")),
            "{expired_gate:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// I-4 回归：四个带空间的 provenance 变体必须校验「请求组织 == 空间所属组织」
    /// （数据一致性，与 06.x 先例同口径，Admin 也不放过）——改写组织标签不得把
    /// 证据落到别的组织名下，也不得绕过签发者撤销。
    #[test]
    fn provenance_organization_must_match_the_space_organization() {
        let (mut env, _public_key, pair) = prov_ready("prov-org", "vendor-a");
        let alice = scoped_caller(1001);
        let root = UdsCaller::root(None);
        let digest = "sha256:art-org";
        let signature = prov_sign(&pair, digest);
        let valid_until = now_ms() + 3_600_000;
        // 基线：组织 alpha 与空间 proj-a 所属组织一致 → 绑定与验签照常通过
        assert!(matches!(
            env.svc.handle_uds(alice, prov_binding("bind-1", "vendor-a", "release-signer", digest)),
            FactoryResponse::ProvenanceBound { .. }
        ));
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_verify("ver-1", digest, "ed25519", "root-a", "release-signer", &signature),
            ),
            FactoryResponse::SignatureVerification(_)
        ));

        // 组织标签改写为 beta，空间仍是 proj-a：四个变体一律 EINVAL，且不落任何状态
        let mismatched = vec![
            (
                "provenance:bind-beta",
                FactoryRequest::ProvenanceBindingRegister {
                    organization: "beta".into(),
                    space_id: "proj-a".into(),
                    binding_id: "bind-beta".into(),
                    artifact_id: "art-beta".into(),
                    artifact_digest: "sha256:art-beta".into(),
                    source_commit: "commit-abc123".into(),
                    dependencies: vec![ProvenanceDependency {
                        name: "libx".into(),
                        version: "1.0".into(),
                        digest: "sha256:dep-1".into(),
                    }],
                    build_env: BuildEnvironment {
                        toolchain: "rustc-1.80".into(),
                        target: "aarch64-unknown-linux-gnu".into(),
                        env_id: "builder-1".into(),
                    },
                    tool: ToolIdentity {
                        vendor: "vendor-a".into(),
                        tool_id: "scanner".into(),
                        version: "1.0".into(),
                    },
                    signer: "release-signer".into(),
                },
            ),
            (
                "signature:ver-beta",
                FactoryRequest::ProvenanceSignatureVerify {
                    organization: "beta".into(),
                    space_id: "proj-a".into(),
                    verification_id: "ver-beta".into(),
                    artifact_digest: digest.into(),
                    policy_id: "sigpol-01".into(),
                    policy_version: "1.0".into(),
                    submission: SignatureSubmission {
                        algorithm: "ed25519".into(),
                        trust_root: "root-a".into(),
                        signer: "release-signer".into(),
                        signature: signature.clone(),
                    },
                },
            ),
            (
                "provenance-exception:exc-beta",
                FactoryRequest::ProvenanceExceptionRegister {
                    organization: "beta".into(),
                    space_id: "proj-a".into(),
                    exception_id: "exc-beta".into(),
                    artifact_digest: digest.into(),
                    requirement: "binding:source_commit".into(),
                    reason: "x".into(),
                    valid_until_ms: valid_until,
                },
            ),
            (
                "release:beta:proj-a:sha256:art-org",
                FactoryRequest::ProvenanceReleaseGate {
                    organization: "beta".into(),
                    space_id: "proj-a".into(),
                    artifact_digest: digest.into(),
                    rule_packs: vec![],
                },
            ),
        ];
        for (target, request) in &mismatched {
            for (who, caller) in [("alice", alice), ("root", root)] {
                let denied = env.svc.handle_uds(caller, request.clone());
                assert!(
                    matches!(&denied, FactoryResponse::Err { code, message }
                        if *code == abi::EINVAL && message.contains("不一致")),
                    "{target}/{who}: {denied:?}"
                );
                assert!(
                    env.svc.audits.iter().any(|a| !a.allowed
                        && a.target == *target
                        && a.reason.contains("不一致")),
                    "改写组织的 {target}/{who} 须入否认审计"
                );
            }
        }
        assert!(env.svc.provenance.bindings.get("bind-beta").is_none(), "改写组织的绑定不得落库");
        assert!(
            env.svc.provenance.verifications.iter().all(|v| v.verification_id != "ver-beta"),
            "改写组织的验签不得入档"
        );
        assert!(env.svc.provenance.exceptions.get("exc-beta").is_none(), "改写组织的例外不得落库");

        // 撤销绕过场景：alpha 撤销签发者后，以组织标签 beta 重新验签/准出仍被一致性校验拦住
        let revoked = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceSignerRevoke {
                organization: "alpha".into(),
                signer: "release-signer".into(),
                reason: "key-compromise".into(),
            },
        );
        assert!(matches!(&revoked, FactoryResponse::SignerRevocation(_)), "{revoked:?}");
        let blocked = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!blocked.passed && blocked.signer_revoked, "{blocked:?}");
        let gate_beta = mismatched[3].1.clone();
        let evade = env.svc.handle_uds(alice, gate_beta);
        assert!(
            matches!(&evade, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("不一致")),
            "改组织标签的准出不得绕过撤销：{evade:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// I-5 回归：签发者撤销/恢复台账按组织记，非 Admin 主体只可在自己有可见空间
    /// 的组织内撤销/恢复；跨组织（另一组织的 Architect）被成员层拦截并入否认审计。
    #[test]
    fn cross_organization_signer_revocation_is_denied() {
        let (mut env, _public_key, _pair) = prov_ready("prov-org-auth", "vendor-a");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002); // beta 的架构师（proj-b QA），在 alpha 无成员关系
        let revoke = |organization: &str, signer: &str| FactoryRequest::ProvenanceSignerRevoke {
            organization: organization.into(),
            signer: signer.into(),
            reason: "key-compromise".into(),
        };
        let reinstate = |organization: &str, signer: &str| FactoryRequest::ProvenanceSignerReinstate {
            organization: organization.into(),
            signer: signer.into(),
            basis: "re-reviewed".into(),
        };

        // bob 跨组织撤销 alpha 的签发者 → EPERM（成员拦截）+ 否认审计 + 台账不变
        let bob_revoke = env.svc.handle_uds(bob, revoke("alpha", "release-signer"));
        assert!(
            matches!(&bob_revoke, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{bob_revoke:?}"
        );
        assert!(env.svc.provenance.signer_revocations.is_empty(), "跨组织撤销不得落台账");
        assert!(env.svc.audits.iter().any(|a| !a.allowed
            && a.actor == "bob"
            && a.target == "signer:alpha:release-signer"));
        // bob 跨组织恢复 alpha 的签发者同样 EPERM
        let bob_reinstate = env.svc.handle_uds(bob, reinstate("alpha", "release-signer"));
        assert!(
            matches!(&bob_reinstate, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.contains("成员拦截")),
            "{bob_reinstate:?}"
        );
        assert!(env.svc.provenance.signer_revocations.is_empty());

        // 本组织（alpha）的 alice 撤销成功
        let alice_revoke = env.svc.handle_uds(alice, revoke("alpha", "release-signer"));
        assert!(
            matches!(&alice_revoke, FactoryResponse::SignerRevocation(r)
                if r.action == SignerRevocationAction::Revoke),
            "{alice_revoke:?}"
        );
        // bob 仍不得跨组织恢复 alpha 的签发者；撤销态保持
        let bob_reinstate_again = env.svc.handle_uds(bob, reinstate("alpha", "release-signer"));
        assert!(
            matches!(&bob_reinstate_again, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{bob_reinstate_again:?}"
        );
        assert_eq!(env.svc.provenance.signer_revocations.len(), 1);
        assert!(env.svc.provenance.signer_revocations[0].action == SignerRevocationAction::Revoke);

        // 本组织（beta）内授权成立：bob 在 beta 有可见域，可撤销/恢复 beta 的签发者
        let bob_own_revoke = env.svc.handle_uds(bob, revoke("beta", "beta-signer"));
        assert!(
            matches!(&bob_own_revoke, FactoryResponse::SignerRevocation(r)
                if r.action == SignerRevocationAction::Revoke && r.organization == "beta"),
            "{bob_own_revoke:?}"
        );
        let bob_own_reinstate = env.svc.handle_uds(bob, reinstate("beta", "beta-signer"));
        assert!(
            matches!(&bob_own_reinstate, FactoryResponse::SignerRevocation(r)
                if r.action == SignerRevocationAction::Reinstate && r.organization == "beta"),
            "{bob_own_reinstate:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// I-6 回归：验签必须与绑定声明的签发者一致（策略允许的另一签发者验签不算
    /// 证据）；不符为不可豁免缺项 `binding:signer_mismatch`，由绑定签发者验签后准出恢复。
    #[test]
    fn release_gate_blocks_when_verification_signer_differs_from_binding_signer() {
        let mut env = governed_env("prov-signer-mismatch");
        let alice = scoped_caller(1001);
        let (public_a, pair_a) = prov_key(&PROV_SEED_A);
        let (public_b, pair_b) = prov_key(&PROV_SEED_B);
        let digest = "sha256:art-mismatch";
        assert!(matches!(
            env.svc.handle_uds(alice, prov_tool("vendor-a")),
            FactoryResponse::ProvenanceTool(_)
        ));
        // 策略信任两个根、允许两个签发者
        let policy = FactoryRequest::ProvenancePolicyRegister {
            policy_id: "sigpol-01".into(),
            version: "1.0".into(),
            algorithm: "ed25519".into(),
            trust_roots: vec![
                TrustRoot {
                    root_id: "root-a".into(),
                    public_key: public_a.clone(),
                },
                TrustRoot {
                    root_id: "root-b".into(),
                    public_key: public_b.clone(),
                },
            ],
            required_signers: vec!["release-signer".into(), "release-signer-2".into()],
        };
        assert!(matches!(
            env.svc.handle_uds(alice, policy),
            FactoryResponse::SignaturePolicy(_)
        ));
        assert!(matches!(
            env.svc.handle_uds(alice, prov_policy_control("sigpol-01")),
            FactoryResponse::SignaturePolicy(p) if p.controlled()
        ));
        // 绑定声明签发者 release-signer-2
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_binding("bind-1", "vendor-a", "release-signer-2", digest),
            ),
            FactoryResponse::ProvenanceBound { .. }
        ));
        // 验签由同策略允许的另一签发者 release-signer 作出（数学有效、策略放行）
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_verify("ver-other", digest, "ed25519", "root-a", "release-signer", &prov_sign(&pair_a, digest)),
            ),
            FactoryResponse::SignatureVerification(_)
        ));
        let blocked = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(!blocked.passed, "验签人与绑定签发者不一致不得准出：{blocked:?}");
        assert!(!blocked.signature_verified, "不一致的验签不算绑定签名的证据");
        let mismatch = blocked
            .gaps
            .iter()
            .find(|g| g.requirement == "binding:signer_mismatch")
            .unwrap_or_else(|| panic!("须报 setup 缺项 binding:signer_mismatch：{blocked:?}"));
        assert!(mismatch.waived_by.is_none(), "签发者不一致不可豁免");
        assert!(
            mismatch.detail.contains("release-signer-2") && mismatch.detail.contains("release-signer"),
            "{:?}",
            mismatch.detail
        );
        // 该缺项不可豁免（登记拒绝）
        let waive = env.svc.handle_uds(
            alice,
            FactoryRequest::ProvenanceExceptionRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                exception_id: "exc-mismatch".into(),
                artifact_digest: digest.into(),
                requirement: "binding:signer_mismatch".into(),
                reason: "try-waive".into(),
                valid_until_ms: now_ms() + 3_600_000,
            },
        );
        assert!(
            matches!(&waive, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("不可豁免")),
            "{waive:?}"
        );
        // 由绑定声明的签发者 release-signer-2 验签后准出恢复
        assert!(matches!(
            env.svc.handle_uds(
                alice,
                prov_verify("ver-bound", digest, "ed25519", "root-b", "release-signer-2", &prov_sign(&pair_b, digest)),
            ),
            FactoryResponse::SignatureVerification(_)
        ));
        let passed = match env.svc.handle_uds(alice, prov_gate(digest, &[])) {
            FactoryResponse::ProvenanceReport(report) => report,
            other => panic!("预期 ProvenanceReport，得到 {other:?}"),
        };
        assert!(passed.passed, "由绑定签发者验签后准出：{passed:?}");
        assert!(passed.signature_verified);
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // —— 09.3 质量证据：晋升重核、分级与跨域、未评定显示、测试门禁与制度钉版 ——

    /// 09.3 测试准备：在 (alpha, proj-a) 登记并受控一份适用任意对象类型的标准
    fn quality_control_standard_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        standard_id: &str,
        version: &str,
        space_id: &str,
    ) {
        let reg = svc.handle_uds(
            caller,
            FactoryRequest::StandardsRegister {
                standard_id: standard_id.into(),
                category: StandardCategory::Gjb,
                version: version.into(),
                organizations: vec!["alpha".into()],
                spaces: vec![space_id.into()],
                object_types: vec![],
                source: "src-formal".into(),
            },
        );
        assert!(matches!(reg, FactoryResponse::Standard(_)), "{reg:?}");
        let ctl = svc.handle_uds(
            caller,
            FactoryRequest::StandardsControl {
                standard_id: standard_id.into(),
                version: version.into(),
            },
        );
        assert!(matches!(ctl, FactoryResponse::Standard(_)), "{ctl:?}");
    }

    fn quality_control_standard(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        standard_id: &str,
        version: &str,
    ) {
        quality_control_standard_in(svc, caller, standard_id, version, "proj-a");
    }

    fn quality_clause(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        clause_id: &str,
        standard_id: &str,
        version: &str,
    ) {
        let reg = svc.handle_uds(
            caller,
            FactoryRequest::StandardsClauseRegister {
                clause_id: clause_id.into(),
                standard_id: standard_id.into(),
                standard_version: version.into(),
                topic: "quality-evidence".into(),
                anchor: "p1#1".into(),
                rule_version: "r1".into(),
            },
        );
        assert!(matches!(reg, FactoryResponse::Clause(_)), "{reg:?}");
    }

    fn quality_signoff(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        clause_id: &str,
        digest: &str,
        valid_until_ms: u64,
    ) {
        let signed = svc.handle_uds(
            caller,
            FactoryRequest::StandardsClauseSignoff {
                clause_id: clause_id.into(),
                digest: digest.into(),
                valid_until_ms,
            },
        );
        assert!(matches!(signed, FactoryResponse::StandardsSignoff(_)), "{signed:?}");
    }

    fn quality_stage_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        digest: &str,
    ) {
        match svc.handle_uds(
            caller,
            FactoryRequest::PromotionStageRegister {
                organization: "alpha".into(),
                space_id: space_id.into(),
                artifact_digest: digest.into(),
                // 作者字段留空 = 取认证调用方（作者基准不采信自报作者）
                author: String::new(),
            },
        ) {
            FactoryResponse::StageEntry(entry) => {
                assert_eq!(entry.stage, LibraryStage::Dev, "制品只从开发库登记入库");
                assert_eq!(entry.author, entry.registered_by, "作者基准 = 入库登记人（认证调用方）");
            }
            other => panic!("预期 StageEntry，得到 {other:?}"),
        }
    }

    fn quality_stage(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        digest: &str,
    ) {
        quality_stage_in(svc, caller, "proj-a", digest);
    }

    fn quality_mark_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        digest: &str,
        level: ClassificationLevel,
    ) {
        match svc.handle_uds(
            caller,
            FactoryRequest::ClassificationMarkSet {
                organization: "alpha".into(),
                space_id: space_id.into(),
                artifact_digest: digest.into(),
                level,
            },
        ) {
            FactoryResponse::Classification(mark) => assert_eq!(mark.level, level),
            other => panic!("预期 Classification，得到 {other:?}"),
        }
    }

    fn quality_mark(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        digest: &str,
        level: ClassificationLevel,
    ) {
        quality_mark_in(svc, caller, "proj-a", digest, level);
    }

    #[allow(clippy::too_many_arguments)]
    fn quality_assessment_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        id: &str,
        digest: &str,
        conclusion: AssessmentConclusion,
        valid_until_ms: u64,
    ) {
        match svc.handle_uds(
            caller,
            FactoryRequest::AssessmentRegister {
                assessment_id: id.into(),
                organization: "alpha".into(),
                space_id: space_id.into(),
                artifact_digest: digest.into(),
                authority: "supervisor".into(),
                conclusion,
                materials_ref: "assess-report".into(),
                valid_until_ms,
            },
        ) {
            FactoryResponse::Assessment(record) => assert_eq!(record.conclusion, conclusion),
            other => panic!("预期 Assessment，得到 {other:?}"),
        }
    }

    fn quality_assessment(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        id: &str,
        digest: &str,
        conclusion: AssessmentConclusion,
        valid_until_ms: u64,
    ) {
        quality_assessment_in(svc, caller, "proj-a", id, digest, conclusion, valid_until_ms);
    }

    #[allow(clippy::too_many_arguments)]
    fn quality_test_result_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        id: &str,
        digest: &str,
        process_exit_code: i32,
        cases: &[(&str, bool)],
    ) {
        match svc.handle_uds(
            caller,
            FactoryRequest::TestResultRegister {
                result_id: id.into(),
                organization: "alpha".into(),
                space_id: space_id.into(),
                artifact_digest: digest.into(),
                tool_identity: "cargo-test".into(),
                build_id: "build-1".into(),
                process_exit_code,
                cases: cases
                    .iter()
                    .map(|(case_id, passed)| TestCase {
                        case_id: (*case_id).into(),
                        passed: *passed,
                    })
                    .collect(),
                source_ref: "test-log".into(),
            },
        ) {
            FactoryResponse::TestResult(record) => assert_eq!(record.process_exit_code, process_exit_code),
            other => panic!("预期 TestResult，得到 {other:?}"),
        }
    }

    fn quality_test_result(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        id: &str,
        digest: &str,
        process_exit_code: i32,
        cases: &[(&str, bool)],
    ) {
        quality_test_result_in(svc, caller, "proj-a", id, digest, process_exit_code, cases);
    }

    fn quality_gate_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        evaluation_id: &str,
        digest: &str,
    ) -> ReleaseGateReport {
        match svc.handle_uds(
            caller,
            FactoryRequest::ReleaseQualityGate {
                evaluation_id: evaluation_id.into(),
                organization: "alpha".into(),
                space_id: space_id.into(),
                artifact_digest: digest.into(),
                subject: "发布前质量评价".into(),
            },
        ) {
            FactoryResponse::ReleaseGate(report) => report,
            other => panic!("预期 ReleaseGate，得到 {other:?}"),
        }
    }

    fn quality_gate(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        evaluation_id: &str,
        digest: &str,
    ) -> ReleaseGateReport {
        quality_gate_in(svc, caller, "proj-a", evaluation_id, digest)
    }

    fn promotion_in(
        promotion_id: &str,
        space_id: &str,
        target_space_id: Option<&str>,
        digest: &str,
        to_stage: LibraryStage,
    ) -> FactoryRequest {
        FactoryRequest::PromotionCreate {
            promotion_id: promotion_id.into(),
            organization: "alpha".into(),
            space_id: space_id.into(),
            target_space_id: target_space_id.map(str::to_string),
            artifact_digest: digest.into(),
            to_stage,
            object_type: "software".into(),
        }
    }

    fn promotion(promotion_id: &str, digest: &str, to_stage: LibraryStage) -> FactoryRequest {
        promotion_in(promotion_id, "proj-a", None, digest, to_stage)
    }

    fn quality_status_in(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        space_id: &str,
        digest: &str,
    ) -> QualityStatusExport {
        match svc.handle_uds(
            caller,
            FactoryRequest::QualityStatus {
                organization: "alpha".into(),
                space_id: space_id.into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
            },
        ) {
            FactoryResponse::QualityStatus(export) => export,
            other => panic!("预期 QualityStatus，得到 {other:?}"),
        }
    }

    fn quality_status_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        digest: &str,
    ) -> QualityStatusExport {
        quality_status_in(svc, caller, "proj-a", digest)
    }

    fn quality_recheck_of(
        svc: &mut FactoryService<MockRuntimeClient, MockExec>,
        caller: UdsCaller,
        digest: &str,
    ) -> RecheckReport {
        match svc.handle_uds(
            caller,
            FactoryRequest::QualityRecheck {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                target_space_id: None,
                object_type: "software".into(),
                artifact_digest: digest.into(),
            },
        ) {
            FactoryResponse::Recheck(report) => report,
            other => panic!("预期 Recheck，得到 {other:?}"),
        }
    }

    /// 09.3 晋升链路（1.14 + 09.3）：同一摘要逐级 dev→controlled→product；越级/未入库/角色
    /// 闸门被拒；五项重核 + 测评结论在晋升时刻重算；晋升历史保留；重启（WAL 重放）一致，
    /// 成员可见域（list_scope/空间强制）把关，Admin 可读全量。
    #[test]
    fn quality_promotion_is_stepwise_rechecked_and_survives_restart() {
        let mut env = governed_env("quality-promotion");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002);
        let dave = scoped_caller(1004);
        let erin = scoped_caller(1005);
        let gina = scoped_caller(1007);
        let digest = "sha256:artifact-a";
        let future = now_ms() + 3_600_000;

        // 制度 + 条款 + 该摘要的条款签署；分级 Internal；主管方测评通过；测试项全过
        quality_control_standard(&mut env.svc, alice, "gjb-q", "2024");
        quality_clause(&mut env.svc, alice, "c-q", "gjb-q", "2024");
        quality_signoff(&mut env.svc, alice, "c-q", digest, future);

        // 角色闸门：EndUser 无 WorkflowCreate；Developer 无 AssetPromote（发布类动作）
        let denied_gina = env.svc.handle_uds(
            gina,
            FactoryRequest::PromotionStageRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                author: "erin".into(),
            },
        );
        assert!(
            matches!(&denied_gina, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{denied_gina:?}"
        );
        assert!(env.svc.promotions.stage_entries.is_empty(), "角色拒绝不得落库");

        quality_stage(&mut env.svc, erin, digest);
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-1", digest, AssessmentConclusion::Passed, future);
        quality_test_result(&mut env.svc, alice, "tr-1", digest, 0, &[("t-1", true), ("t-2", true)]);
        let gate = quality_gate(&mut env.svc, alice, "ev-1", digest);
        assert!(gate.met, "测试项全通过 → 达标：{gate:?}");

        // 越级发布被拒：dev 直接到 product（同一摘要须逐级晋升）
        let skip = env.svc.handle_uds(alice, promotion("p-skip", digest, LibraryStage::Product));
        assert!(
            matches!(&skip, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("越级") && message.contains("逐级")),
            "{skip:?}"
        );
        // 未入库摘要被拒：制品摘要必须在当前阶段
        let missing = env
            .svc
            .handle_uds(alice, promotion("p-none", "sha256:never-staged", LibraryStage::Controlled));
        assert!(
            matches!(&missing, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("未登记入库")),
            "{missing:?}"
        );
        // Developer（无 AssetPromote）与 beta 的 QA bob（成员层不可见）均被拒
        let dev_denied = env.svc.handle_uds(erin, promotion("p-erin", digest, LibraryStage::Controlled));
        assert!(
            matches!(&dev_denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{dev_denied:?}"
        );
        let foreign = env.svc.handle_uds(bob, promotion("p-bob", digest, LibraryStage::Controlled));
        assert!(
            matches!(&foreign, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{foreign:?}"
        );
        // 拒绝不改变当前阶段
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "proj-a", digest).map(|e| e.stage),
            Some(LibraryStage::Dev)
        );

        // dev → controlled：逐级晋升成功，晋升时刻重核五项 + 测评结论全通过
        let first = env.svc.handle_uds(alice, promotion("p-1", digest, LibraryStage::Controlled));
        let report1 = match &first {
            FactoryResponse::Promotion { record, report } => {
                assert_eq!(
                    (record.from_stage, record.to_stage),
                    (LibraryStage::Dev, LibraryStage::Controlled)
                );
                assert_eq!(record.author.as_str(), "erin", "作者取入库登记，不采信调用方");
                assert_eq!(record.signer.as_str(), "alice");
                report.clone()
            }
            other => panic!("预期 Promotion，得到 {other:?}"),
        };
        assert_eq!(report1.outcome, RecheckOutcome::Passed, "{}", report1.summary());
        assert!(report1.entries.iter().all(|e| e.status == RecheckStatus::Passed), "{}", report1.summary());

        // controlled → product：产品库发布前须有达标评价（ev-1 达标）
        let second = env.svc.handle_uds(alice, promotion("p-2", digest, LibraryStage::Product));
        let report2 = match &second {
            FactoryResponse::Promotion { record, report } => {
                assert_eq!(
                    (record.from_stage, record.to_stage),
                    (LibraryStage::Controlled, LibraryStage::Product)
                );
                report.clone()
            }
            other => panic!("预期 Promotion，得到 {other:?}"),
        };
        assert_eq!(report2.outcome, RecheckOutcome::Passed, "{}", report2.summary());

        // 历史保留 / 旧版可追溯：两次晋升与评价回写都在审计导出面
        let export = quality_status_of(&mut env.svc, alice, digest);
        assert_eq!(export.outcome, RecheckOutcome::Passed, "{}", export.note);
        assert!(!export.unassessed);
        assert_eq!(export.promotions.len(), 2, "两次晋升历史保留：{:?}", export.promotions);
        assert_eq!(
            (export.promotions[0].promotion_id.as_str(), export.promotions[1].promotion_id.as_str()),
            ("p-1", "p-2")
        );
        assert_eq!(export.evaluations.len(), 1);
        assert!(export.evaluations[0].met);

        // 晋升/审批重核查询：查询时刻重算（签署人 = 认证调用方 alice；作者取入库登记 erin）
        let recheck = quality_recheck_of(&mut env.svc, alice, digest);
        assert_eq!(recheck.outcome, RecheckOutcome::Passed, "{}", recheck.summary());
        assert!(recheck.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
            && e.status == RecheckStatus::Passed
            && e.detail.contains("独立于作者 erin")));
        // 只读显示面按已记录签署人（alice）判定，不按读者身份：非 QA（dave 是 PM）读取得到同一结论
        let by_dave = quality_recheck_of(&mut env.svc, dave, digest);
        assert_eq!(by_dave.outcome, RecheckOutcome::Passed, "{}", by_dave.summary());
        assert!(
            by_dave.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::Passed
                && e.detail.contains("签署人 alice 独立于作者 erin")),
            "{}",
            by_dave.summary()
        );
        assert_eq!(by_dave.entries, recheck.entries, "只读显示不随读者身份变化");

        // 成员可见域（enforce_request_scope + list_scope）：beta 的 bob 与无成员关系的 gina 不可见
        for caller in [bob, gina] {
            let denied_status = env.svc.handle_uds(
                caller,
                FactoryRequest::QualityStatus {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    object_type: "software".into(),
                    artifact_digest: digest.into(),
                },
            );
            assert!(
                matches!(&denied_status, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
                "{denied_status:?}"
            );
        }
        // Admin 可读全量并看到同一晋升历史
        let admin_export = quality_status_of(&mut env.svc, UdsCaller::root(None), digest);
        assert_eq!(admin_export.promotions, export.promotions);
        assert_eq!(admin_export.evaluations, export.evaluations);

        // 审计读过滤（audit_target_space 已扩展 09.3 目标）：alice 可见 proj-a 晋升审计，
        // beta 的 bob 不得看到 alpha 空间的质量审计
        let alice_audits = match env.svc.handle_uds(alice, FactoryRequest::AuditList) {
            FactoryResponse::Audits(v) => v,
            other => panic!("预期 Audits，得到 {other:?}"),
        };
        assert!(
            alice_audits.iter().any(|a| a.target == "promotion:p-1"),
            "alice 应能看到 proj-a 的晋升审计"
        );
        let bob_audits = match env.svc.handle_uds(bob, FactoryRequest::AuditList) {
            FactoryResponse::Audits(v) => v,
            other => panic!("预期 Audits，得到 {other:?}"),
        };
        assert!(
            !bob_audits.iter().any(|a| a.target == "promotion:p-1"),
            "bob 不得看到 alpha/proj-a 的晋升审计"
        );

        // 重启（WAL 重放）一致：晋升/分级/测评/测试结果/评价台账一致，审计从 jsonl 重载一致
        let audited_before = env.svc.audits.len();
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.promotions, env.svc.promotions, "重启后晋升等台账须一致");
        assert_eq!(restarted.audits.len(), audited_before, "审计从 jsonl 重载一致");
        let after_restart = quality_status_of(&mut restarted, alice, digest);
        assert_eq!(after_restart.outcome, RecheckOutcome::Passed);
        assert_eq!(after_restart.promotions, export.promotions, "重启后晋升历史一致");
        assert_eq!(after_restart.evaluations, export.evaluations);
        // 重启后仍不可重复/回退晋升
        let again = restarted.handle_uds(alice, promotion("p-3", digest, LibraryStage::Product));
        assert!(
            matches!(&again, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("不得回退或重复晋升")),
            "{again:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 重核失败各路径（缺分级、签署独立性、缺测评结论未评定、跨域授权）+ 1.06 测试门禁：
    /// 进程退出码 0 但有失败项 → 不达标并阻断产品库晋升；退出码 1 但测试项全过 → 达标
    /// （退出码不作判据）；核查结果回写评价记录并追加保留；过期例外不豁免（expired 标签）。
    #[test]
    fn quality_recheck_rejects_failed_items_and_test_gate_ignores_exit_code() {
        let mut env = governed_env("quality-recheck");
        let alice = scoped_caller(1001);
        let dave = scoped_caller(1004);
        let erin = scoped_caller(1005);
        let digest = "sha256:artifact-b";
        let future = now_ms() + 3_600_000;

        quality_control_standard(&mut env.svc, alice, "gjb-r", "2024");
        quality_clause(&mut env.svc, alice, "c-r", "gjb-r", "2024");
        quality_signoff(&mut env.svc, alice, "c-r", digest, future);
        quality_stage(&mut env.svc, erin, digest);

        // ① 缺分级标记 → 拒绝并指明失效项“分级”
        let no_mark = env.svc.handle_uds(alice, promotion("p-cls", digest, LibraryStage::Controlled));
        assert!(
            matches!(&no_mark, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("重核未通过") && message.contains("分级")),
            "{no_mark:?}"
        );
        let reject_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-cls")
            .expect("重核拒绝须落否认审计");
        assert!(reject_audit.reason.starts_with("promotion-rejected"), "{}", reject_audit.reason);
        assert!(reject_audit.reason.contains("分级"), "{}", reject_audit.reason);

        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);

        // ② 签署独立性：dave 是 proj-a 的 PM（非 QA）→ 失败并指明“签署独立性”
        let non_qa = env.svc.handle_uds(dave, promotion("p-sign", digest, LibraryStage::Controlled));
        assert!(
            matches!(&non_qa, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("签署独立性=未通过")),
            "{non_qa:?}"
        );
        // ②b 自签（作者 = 签署人 dave）→ 同样失败并指明不得签署自己
        let self_digest = "sha256:artifact-self";
        quality_signoff(&mut env.svc, alice, "c-r", self_digest, future);
        quality_stage(&mut env.svc, dave, self_digest);
        quality_mark(&mut env.svc, alice, self_digest, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-self", self_digest, AssessmentConclusion::Passed, future);
        let self_sign = env.svc.handle_uds(dave, promotion("p-self", self_digest, LibraryStage::Controlled));
        assert!(
            matches!(&self_sign, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("签署独立性=未通过")),
            "{self_sign:?}"
        );
        assert!(
            matches!(&self_sign, FactoryResponse::Err { message, .. } if message.contains("不得签署自己")),
            "自签拒绝须给出明细：{self_sign:?}"
        );
        // 只读查询面此时尚无签署记录（拒绝不落记录）→ 签署独立性待签署人判定，不按读者身份
        // 把读者（dave）判成签署人；决策路径的强制判定见上面的自签拒绝
        let self_report = quality_recheck_of(&mut env.svc, dave, self_digest);
        assert!(
            self_report.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::PendingSigner),
            "{}",
            self_report.summary()
        );

        // ③ 缺主管方测评结论 → 显式未评定（unassessed 标签；不是静默通过/失败）
        let unassessed = env.svc.handle_uds(alice, promotion("p-un", digest, LibraryStage::Controlled));
        assert!(
            matches!(&unassessed, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("unassessed") && message.contains("未评定") && message.contains("测评结论")),
            "{unassessed:?}"
        );
        let unassessed_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-un")
            .expect("未评定拒绝须落审计");
        assert!(unassessed_audit.reason.starts_with("unassessed"), "{}", unassessed_audit.reason);

        quality_assessment(&mut env.svc, alice, "as-r", digest, AssessmentConclusion::Passed, future);

        // ④ 跨域授权：密级升 Confidential → 无授权则失败并指明“跨域授权”
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Confidential);
        let cross_fail = env.svc.handle_uds(alice, promotion("p-cross", digest, LibraryStage::Controlled));
        assert!(
            matches!(&cross_fail, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("跨域授权")),
            "{cross_fail:?}"
        );
        // 登记时已过期的跨域授权被拒（expired）
        let expired_approval = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-old".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                from_space_id: None,
                artifact_digest: digest.into(),
                reason: "expired approval".into(),
                valid_until_ms: now_ms() - 1,
            },
        );
        assert!(
            matches!(&expired_approval, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("expired")),
            "{expired_approval:?}"
        );
        // 有效期内的跨域授权 → dev → controlled 晋升通过
        let approval = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                from_space_id: None,
                artifact_digest: digest.into(),
                reason: "confidential release".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(approval, FactoryResponse::CrossDomainApproval(_)), "{approval:?}");
        let ctrl = env.svc.handle_uds(alice, promotion("p-ctrl", digest, LibraryStage::Controlled));
        assert!(
            matches!(&ctrl, FactoryResponse::Promotion { record, report }
                if record.to_stage == LibraryStage::Controlled
                    && report.outcome == RecheckOutcome::Passed
                    && report.entries.iter().any(|e| e.item == RecheckItem::CrossDomain
                        && e.status == RecheckStatus::Passed
                        && e.detail.contains("cd-1"))),
            "{ctrl:?}"
        );

        // ⑤ 1.06：进程退出码 0 但测试项有失败 → 不得达标；结果回写评价（未达标）
        quality_test_result(&mut env.svc, alice, "tr-bad", digest, 0, &[("t-1", true), ("t-2", false)]);
        let gate_bad = quality_gate(&mut env.svc, alice, "ev-bad", digest);
        assert!(!gate_bad.met, "退出码 0 但有失败项不得达标：{gate_bad:?}");
        assert_eq!(gate_bad.process_exit_code, Some(0), "退出码仅入档");
        assert_eq!((gate_bad.total, gate_bad.passed, gate_bad.failed), (2, 1, 1));
        assert!(!gate_bad.evaluation.met, "评价回写未达标");
        assert_eq!(gate_bad.evaluation.evidence_ref.as_str(), "tr-bad");
        assert_eq!(gate_bad.evaluation.subject.as_str(), "发布前质量评价");
        assert!(gate_bad.reason.contains("不作判据"), "{}", gate_bad.reason);
        let blocked_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "evaluation:ev-bad")
            .expect("未达标门禁须落否认审计");
        assert!(blocked_audit.reason.starts_with("test-gate-blocked"), "{}", blocked_audit.reason);

        // 产品库晋升被阻断：显式 test-gate-blocked + 原因
        let blocked = env.svc.handle_uds(alice, promotion("p-prod-blocked", digest, LibraryStage::Product));
        assert!(
            matches!(&blocked, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("test-gate-blocked") && message.contains("未达标")),
            "{blocked:?}"
        );
        let prod_blocked_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-prod-blocked")
            .expect("发布阻断须落否认审计");
        assert!(prod_blocked_audit.reason.starts_with("test-gate-blocked"), "{}", prod_blocked_audit.reason);

        // 无测试结果记录 → 无记录视为未达标，评价证据引用为空
        let no_result = quality_gate(&mut env.svc, alice, "ev-none", self_digest);
        assert!(!no_result.met, "无记录视为未达标：{no_result:?}");
        assert!(no_result.result.is_none());
        assert_eq!(no_result.evaluation.evidence_ref, "");
        assert!(no_result.reason.contains("无测试结果记录"), "{}", no_result.reason);

        // 反向同样成立：退出码 1 但测试项全过 → 达标
        quality_test_result(&mut env.svc, alice, "tr-good", digest, 1, &[("t-1", true), ("t-2", true)]);
        let gate_good = quality_gate(&mut env.svc, alice, "ev-good", digest);
        assert!(gate_good.met, "退出码 1 但测试项全过 → 达标（退出码不作判据）：{gate_good:?}");
        assert_eq!(gate_good.process_exit_code, Some(1));
        assert!(gate_good.evaluation.met);
        assert_eq!(gate_good.evaluation.evidence_ref.as_str(), "tr-good");

        // 最新评价达标 → 产品库晋升成功；评价记录追加保留（未达标与达标都在）
        let prod = env.svc.handle_uds(alice, promotion("p-prod", digest, LibraryStage::Product));
        assert!(
            matches!(&prod, FactoryResponse::Promotion { record, report }
                if record.to_stage == LibraryStage::Product && report.outcome == RecheckOutcome::Passed),
            "{prod:?}"
        );
        let export = quality_status_of(&mut env.svc, alice, digest);
        let eval_ids: Vec<&str> = export.evaluations.iter().map(|e| e.evaluation_id.as_str()).collect();
        assert_eq!(eval_ids, vec!["ev-bad", "ev-good"], "评价记录追加保留：{eval_ids:?}");
        assert!(!export.evaluations[0].met && export.evaluations[1].met);

        // ⑥ 例外期限：已过期的 09.2 例外不豁免（夺冠失败场景的 expired 路径；只读注入不落盘）
        let exp_digest = "sha256:artifact-exp";
        quality_signoff(&mut env.svc, alice, "c-r", exp_digest, future);
        quality_stage(&mut env.svc, erin, exp_digest);
        quality_mark(&mut env.svc, alice, exp_digest, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-exp", exp_digest, AssessmentConclusion::Passed, future);
        let expired_at = now_ms().saturating_sub(1_000);
        env.svc.provenance.exceptions.insert(
            "exc-exp".into(),
            factory_core::provenance::ProvenanceException {
                exception_id: "exc-exp".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: exp_digest.into(),
                requirement: "binding:source_commit".into(),
                reason: "expired waiver".into(),
                approved_by: "alice".into(),
                valid_until_ms: expired_at,
                at_ms: expired_at.saturating_sub(1_000),
            },
        );
        let expired_promote = env.svc.handle_uds(alice, promotion("p-exp", exp_digest, LibraryStage::Controlled));
        assert!(
            matches!(&expired_promote, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("expired") && message.contains("例外期限")),
            "{expired_promote:?}"
        );
        let expired_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-exp")
            .expect("过期例外拒绝须落审计");
        assert!(expired_audit.reason.starts_with("expired"), "{}", expired_audit.reason);
        // 归档标签落盘可检索：evidence / expired / test-gate-blocked 均在 audit.jsonl 里
        let log = std::fs::read_to_string(env.dir.join("audit.jsonl")).expect("审计流水须落盘");
        for label in [
            format!("{AUDIT_LABEL_QUALITY_EVIDENCE}: "),
            format!("{AUDIT_LABEL_QUALITY_EXPIRED}: "),
            format!("{AUDIT_LABEL_TEST_GATE_BLOCKED}: "),
        ] {
            assert!(log.contains(&label), "审计流水缺归档标签 {label}");
        }
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 分保/分级（6.14 P0）：先确认适用制度和范围（未确认 → 拒绝进入后续核查；草稿制度
    /// 不可确认），再逐项验分级标记/跨域审批/审计材料/测评材料（缺项逐项列出，缺测评材料
    /// 记未评定）；补全后通过；角色闸门（Developer 无批准类动作）。
    #[test]
    fn quality_assurance_confirms_scope_then_checks_classification_items() {
        let mut env = governed_env("quality-assurance");
        let alice = scoped_caller(1001);
        let erin = scoped_caller(1005);
        let digest = "sha256:artifact-c";
        let future = now_ms() + 3_600_000;

        let check = |svc: &mut FactoryService<MockRuntimeClient, MockExec>,
                     caller: UdsCaller|
         -> FactoryResponse {
            svc.handle_uds(
                caller,
                FactoryRequest::AssuranceCheck {
                    organization: "alpha".into(),
                    space_id: "proj-a".into(),
                    object_type: "software".into(),
                    artifact_digest: digest.into(),
                },
            )
        };

        // 未经确认适用制度和范围 → 拒绝进入后续核查（6.14 前置），审计 assurance-rejected
        let unconfirmed = check(&mut env.svc, alice);
        assert!(
            matches!(&unconfirmed, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("未确认适用制度和范围")),
            "{unconfirmed:?}"
        );
        let denied_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target.starts_with("assurance:"))
            .expect("未确认即核查须落否认审计");
        assert!(denied_audit.reason.starts_with("assurance-rejected"), "{}", denied_audit.reason);

        // 草稿制度（未受控）不得进入适用制度和范围确认
        let draft = env.svc.handle_uds(
            alice,
            FactoryRequest::StandardsRegister {
                standard_id: "gjb-draft".into(),
                category: StandardCategory::Gjb,
                version: "1".into(),
                organizations: vec!["alpha".into()],
                spaces: vec!["proj-a".into()],
                object_types: vec![],
                source: "src-formal".into(),
            },
        );
        assert!(matches!(draft, FactoryResponse::Standard(_)), "{draft:?}");
        let bad_confirm = env.svc.handle_uds(
            alice,
            FactoryRequest::AssuranceScopeConfirm {
                confirmation_id: "cf-bad".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
                standards: vec!["gjb-draft@1".into()],
            },
        );
        assert!(
            matches!(&bad_confirm, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("未受控")),
            "{bad_confirm:?}"
        );
        assert!(
            env.svc.promotions.assurance_confirmation("alpha", "proj-a", "software", digest).is_none(),
            "确认被拒不得落库"
        );

        // 受控制度 + 范围确认（确认人 = 认证调用方）
        quality_control_standard(&mut env.svc, alice, "gjb-a", "2024");
        let confirm = env.svc.handle_uds(
            alice,
            FactoryRequest::AssuranceScopeConfirm {
                confirmation_id: "cf-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
                standards: vec!["gjb-a@2024".into()],
            },
        );
        match confirm {
            FactoryResponse::AssuranceScope(c) => {
                assert_eq!(c.confirmed_by.as_str(), "alice");
                assert_eq!(c.standards, vec!["gjb-a@2024".to_string()]);
            }
            other => panic!("预期 AssuranceScope，得到 {other:?}"),
        }

        // 确认后逐项核查：缺分级标记 + 缺审计材料（逐项列出）→ Failed；缺测评材料记未评定
        let itemized = match check(&mut env.svc, alice) {
            FactoryResponse::Assurance(report) => report,
            other => panic!("预期 Assurance，得到 {other:?}"),
        };
        assert_eq!(itemized.outcome, RecheckOutcome::Failed, "{:?}", itemized.entries);
        let failed_items: Vec<AssuranceItem> = itemized
            .entries
            .iter()
            .filter(|e| e.status == RecheckStatus::Failed)
            .map(|e| e.item)
            .collect();
        assert_eq!(
            failed_items,
            vec![AssuranceItem::Classification, AssuranceItem::Audit],
            "缺项逐项列出：{:?}",
            itemized.entries
        );
        let assessment_item = itemized
            .entries
            .iter()
            .find(|e| e.item == AssuranceItem::AssessmentMaterials)
            .expect("测评材料项须逐项列出");
        assert_eq!(assessment_item.status, RecheckStatus::Unassessed, "缺测评材料 → 未评定：{:?}", assessment_item);
        assert_eq!(itemized.confirmed_standards, vec!["gjb-a@2024".to_string()]);

        // 分级 Internal + 分保材料（审计材料 + 测评材料）→ 逐项通过
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);
        let mats = env.svc.handle_uds(
            alice,
            FactoryRequest::AssuranceMaterialsRegister {
                materials_id: "mat-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                audit_ref: "audit-log#1".into(),
                assessment_ref: "assess-report#1".into(),
            },
        );
        assert!(matches!(mats, FactoryResponse::AssuranceMaterials(_)), "{mats:?}");
        let passed = match check(&mut env.svc, alice) {
            FactoryResponse::Assurance(report) => report,
            other => panic!("预期 Assurance，得到 {other:?}"),
        };
        assert_eq!(passed.outcome, RecheckOutcome::Passed, "{:?}", passed.entries);
        assert!(!passed.unassessed);

        // 密级升 Confidential：无跨域审批 → 该项失败（逐项）
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Confidential);
        let needs_cross = match check(&mut env.svc, alice) {
            FactoryResponse::Assurance(report) => report,
            other => panic!("预期 Assurance，得到 {other:?}"),
        };
        assert_eq!(needs_cross.outcome, RecheckOutcome::Failed, "{:?}", needs_cross.entries);
        assert!(
            needs_cross.entries.iter().any(|e| e.item == AssuranceItem::CrossDomain
                && e.status == RecheckStatus::Failed
                && e.detail.contains("缺跨域审批")),
            "{:?}",
            needs_cross.entries
        );
        // 登记有效期内跨域审批 → 通过（过期不授权由 09.3 登记拒绝与重核期验证守）
        let approval = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                from_space_id: None,
                artifact_digest: digest.into(),
                reason: "confidential assurance release".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(approval, FactoryResponse::CrossDomainApproval(_)), "{approval:?}");
        let passed2 = match check(&mut env.svc, alice) {
            FactoryResponse::Assurance(report) => report,
            other => panic!("预期 Assurance，得到 {other:?}"),
        };
        assert_eq!(passed2.outcome, RecheckOutcome::Passed, "{:?}", passed2.entries);

        // 角色闸门：Developer（无 ApproveDesignGate）不能确认适用制度和范围
        let erin_confirm = env.svc.handle_uds(
            erin,
            FactoryRequest::AssuranceScopeConfirm {
                confirmation_id: "cf-erin".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
                standards: vec!["gjb-a@2024".into()],
            },
        );
        assert!(
            matches!(&erin_confirm, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{erin_confirm:?}"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 制度版本化与工单钉版（9.03）：受控版本才可钉版；新工单钉最新受控版本（新版），
    /// 旧工单只能经授权重放钉死原版（未授权/过期/错版授权均拒）；重启（WAL 重放）后钉版、
    /// 授权与重放台账一致且仍可授权重放；角色闸门与成员层拦截。
    #[test]
    fn quality_policy_versions_pin_new_orders_and_authorize_old_replay() {
        let mut env = governed_env("quality-policy");
        let alice = scoped_caller(1001);
        let bob = scoped_caller(1002);
        let erin = scoped_caller(1005);
        let gina = scoped_caller(1007);
        let future = now_ms() + 3_600_000;

        // 制度 v1 登记（草稿态）→ 未受控不能钉版
        let reg1 = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyVersionRegister {
                policy_id: "proc-1".into(),
                version: "1".into(),
                source: "doc-v1".into(),
            },
        );
        assert!(
            matches!(&reg1, FactoryResponse::PolicyVersion(r) if r.status == PolicyVersionStatus::Draft),
            "{reg1:?}"
        );
        let pin_uncontrolled = env.svc.handle_uds(
            alice,
            FactoryRequest::WorkOrderPin {
                work_order_id: "wo-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                policy_id: "proc-1".into(),
            },
        );
        assert!(
            matches!(&pin_uncontrolled, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("没有受控版本")),
            "{pin_uncontrolled:?}"
        );

        // 受控 v1（批准人 = 认证调用方）；工单 wo-a 创建时钉 v1（最新受控版本）
        let ctl1 = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyVersionControl {
                policy_id: "proc-1".into(),
                version: "1".into(),
            },
        );
        assert!(matches!(&ctl1, FactoryResponse::PolicyVersion(r) if r.controlled()), "{ctl1:?}");
        // 重复批准受控拒绝
        let ctl1_dup = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyVersionControl {
                policy_id: "proc-1".into(),
                version: "1".into(),
            },
        );
        assert!(
            matches!(&ctl1_dup, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("已受控")),
            "{ctl1_dup:?}"
        );
        let pin_a = env.svc.handle_uds(
            alice,
            FactoryRequest::WorkOrderPin {
                work_order_id: "wo-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                policy_id: "proc-1".into(),
            },
        );
        let pin_a = match pin_a {
            FactoryResponse::WorkOrderPin(p) => p,
            other => panic!("预期 WorkOrderPin，得到 {other:?}"),
        };
        assert_eq!(pin_a.pinned_version.as_str(), "1", "钉创建时最新受控版本 v1");
        // 同一工单重复钉版拒绝
        let pin_dup = env.svc.handle_uds(
            alice,
            FactoryRequest::WorkOrderPin {
                work_order_id: "wo-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                policy_id: "proc-1".into(),
            },
        );
        assert!(
            matches!(&pin_dup, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("已钉版")),
            "{pin_dup:?}"
        );

        // 制度修订 v2 登记并受控 → 新工单 wo-b 执行新版（钉 v2）
        let reg2 = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyVersionRegister {
                policy_id: "proc-1".into(),
                version: "2".into(),
                source: "doc-v2".into(),
            },
        );
        assert!(matches!(reg2, FactoryResponse::PolicyVersion(_)), "{reg2:?}");
        let ctl2 = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyVersionControl {
                policy_id: "proc-1".into(),
                version: "2".into(),
            },
        );
        assert!(matches!(&ctl2, FactoryResponse::PolicyVersion(r) if r.controlled()), "{ctl2:?}");
        let pin_b = env.svc.handle_uds(
            alice,
            FactoryRequest::WorkOrderPin {
                work_order_id: "wo-b".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                policy_id: "proc-1".into(),
            },
        );
        let pin_b = match pin_b {
            FactoryResponse::WorkOrderPin(p) => p,
            other => panic!("预期 WorkOrderPin，得到 {other:?}"),
        };
        assert_eq!(pin_b.pinned_version.as_str(), "2", "新工单钉最新受控版本 v2");

        // 旧工单 wo-a 未授权重放被拒（replay-denied 审计），且不落重放记录
        let unauthorized = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-0".into(),
                work_order_id: "wo-a".into(),
            },
        );
        assert!(
            matches!(&unauthorized, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("replay-denied") && message.contains("没有重放授权")),
            "{unauthorized:?}"
        );
        let denied_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "policy-replay:rp-0")
            .expect("未授权重放须落否认审计");
        assert!(denied_audit.reason.starts_with("replay-denied"), "{}", denied_audit.reason);
        assert!(env.svc.promotions.replays.is_empty(), "未授权重放不得落记录");

        // 重放授权只能指向该工单钉死的原版（请求 v2 被拒）；登记时已过期被拒（expired）
        let wrong_auth = env.svc.handle_uds(
            alice,
            FactoryRequest::ReplayAuthorizationRegister {
                authorization_id: "ra-bad".into(),
                work_order_id: "wo-a".into(),
                policy_id: "proc-1".into(),
                version: "2".into(),
                valid_until_ms: future,
            },
        );
        assert!(
            matches!(&wrong_auth, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("钉死的原版")),
            "{wrong_auth:?}"
        );
        let expired_auth = env.svc.handle_uds(
            alice,
            FactoryRequest::ReplayAuthorizationRegister {
                authorization_id: "ra-exp".into(),
                work_order_id: "wo-a".into(),
                policy_id: "proc-1".into(),
                version: "1".into(),
                valid_until_ms: now_ms() - 1,
            },
        );
        assert!(
            matches!(&expired_auth, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("expired")),
            "{expired_auth:?}"
        );

        // 授权指向钉死原版 v1 → 旧工单在授权下重放原版（新版 v2 并存可见）
        let auth = env.svc.handle_uds(
            alice,
            FactoryRequest::ReplayAuthorizationRegister {
                authorization_id: "ra-1".into(),
                work_order_id: "wo-a".into(),
                policy_id: "proc-1".into(),
                version: "1".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(auth, FactoryResponse::ReplayAuthorization(_)), "{auth:?}");
        let replay = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-1".into(),
                work_order_id: "wo-a".into(),
            },
        );
        let record = match replay {
            FactoryResponse::PolicyReplay(r) => r,
            other => panic!("预期 PolicyReplay，得到 {other:?}"),
        };
        assert_eq!(record.version.as_str(), "1", "重放执行工单钉死的原版");
        assert_eq!(record.latest_version.as_deref(), Some("2"), "当前最新受控版本 v2 并存可见");
        assert_eq!(record.authorized_by.as_str(), "alice");
        assert_eq!(record.work_order_id.as_str(), "wo-a");

        // 新工单 wo-b 无授权 → 未授权重放被拒（不能借用 wo-a 的授权）
        let b_denied = env.svc.handle_uds(
            alice,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-2".into(),
                work_order_id: "wo-b".into(),
            },
        );
        assert!(
            matches!(&b_denied, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("replay-denied") && message.contains("没有重放授权")),
            "{b_denied:?}"
        );

        // 角色闸门：Developer 无批准类动作 → 重放授权 EPERM；EndUser 无 WorkflowAdvance → 重放 EPERM
        let erin_auth = env.svc.handle_uds(
            erin,
            FactoryRequest::ReplayAuthorizationRegister {
                authorization_id: "ra-erin".into(),
                work_order_id: "wo-a".into(),
                policy_id: "proc-1".into(),
                version: "1".into(),
                valid_until_ms: future,
            },
        );
        assert!(
            matches!(&erin_auth, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{erin_auth:?}"
        );
        let gina_replay = env.svc.handle_uds(
            gina,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-gina".into(),
                work_order_id: "wo-a".into(),
            },
        );
        assert!(
            matches!(&gina_replay, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{gina_replay:?}"
        );
        // 跨组织主体（beta 的 bob）按钉版空间做成员层拦截
        let bob_replay = env.svc.handle_uds(
            bob,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-bob".into(),
                work_order_id: "wo-a".into(),
            },
        );
        assert!(
            matches!(&bob_replay, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{bob_replay:?}"
        );

        // 重启（WAL 重放）一致：钉版/授权/重放台账一致；重启后仍可在原授权下重放
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.promotions, env.svc.promotions, "重启后制度钉版/授权/重放台账须一致");
        let rp3 = restarted.handle_uds(
            alice,
            FactoryRequest::PolicyReplay {
                replay_id: "rp-3".into(),
                work_order_id: "wo-a".into(),
            },
        );
        let record3 = match rp3 {
            FactoryResponse::PolicyReplay(r) => r,
            other => panic!("预期 PolicyReplay，得到 {other:?}"),
        };
        assert_eq!(record3.version.as_str(), "1", "重启后重放仍执行钉死原版");
        assert_eq!(record3.latest_version.as_deref(), Some("2"));
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 未评定显示 + 审计导出保留：缺制度版本 / 缺主管方测评结论两条路径都显式
    /// `未评定`（枚举值，不是静默通过/失败）；导出面仍可用并带未评定标志与晋升/评价
    /// 历史；补上测评结论后转为通过。
    #[test]
    fn quality_unassessed_display_and_export_is_retained() {
        let mut env = governed_env("quality-unassessed");
        let alice = scoped_caller(1001);
        let erin = scoped_caller(1005);
        let future = now_ms() + 3_600_000;
        let no_std = "sha256:artifact-nostd";
        let no_assess = "sha256:artifact-noassess";

        // 路径一：缺制度版本（无受控标准适用）→ 适用范围未评定；其余各项具备
        quality_stage(&mut env.svc, erin, no_std);
        quality_mark(&mut env.svc, alice, no_std, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-nostd", no_std, AssessmentConclusion::Passed, future);
        let r1 = quality_recheck_of(&mut env.svc, alice, no_std);
        assert_eq!(r1.outcome, RecheckOutcome::Unassessed, "缺制度版本 → 未评定：{}", r1.summary());
        assert!(r1.unassessed);
        assert!(
            r1.entries.iter().any(|e| e.item == RecheckItem::Applicability
                && e.status == RecheckStatus::Unassessed
                && e.detail.contains("缺制度版本")),
            "{}",
            r1.summary()
        );
        let export1 = quality_status_of(&mut env.svc, alice, no_std);
        assert!(export1.unassessed, "导出带未评定标志");
        assert_eq!(export1.outcome, RecheckOutcome::Unassessed);
        assert!(export1.note.contains("未评定"), "{}", export1.note);
        assert!(export1.note.contains("审计导出保留"), "{}", export1.note);
        let export_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("quality-status:alpha:proj-a:{no_std}"))
            .expect("导出须落审计");
        assert!(export_audit.reason.starts_with("unassessed"), "{}", export_audit.reason);

        // 路径二：制度具备（受控标准 + 条款 + 签署）但缺主管方测评结论 → 测评结论未评定
        quality_control_standard(&mut env.svc, alice, "gjb-u", "2024");
        quality_clause(&mut env.svc, alice, "c-u", "gjb-u", "2024");
        quality_signoff(&mut env.svc, alice, "c-u", no_assess, future);
        quality_stage(&mut env.svc, erin, no_assess);
        quality_mark(&mut env.svc, alice, no_assess, ClassificationLevel::Internal);
        // 回写一条未达标评价（无测试结果记录），证明未评定状态下审计导出仍保留评价记录
        let gate = quality_gate(&mut env.svc, alice, "ev-u", no_assess);
        assert!(!gate.met);
        let r2 = quality_recheck_of(&mut env.svc, alice, no_assess);
        assert_eq!(r2.outcome, RecheckOutcome::Unassessed, "缺测评结论 → 未评定：{}", r2.summary());
        assert!(r2.unassessed);
        assert!(
            r2.entries.iter().any(|e| e.item == RecheckItem::Assessment
                && e.status == RecheckStatus::Unassessed
                && e.detail.contains("缺主管方测评结论")),
            "{}",
            r2.summary()
        );
        assert!(
            r2.entries.iter().any(|e| e.item == RecheckItem::Applicability && e.status == RecheckStatus::Passed),
            "{}",
            r2.summary()
        );
        let export2 = quality_status_of(&mut env.svc, alice, no_assess);
        assert!(export2.unassessed, "缺测评结论时导出带未评定标志");
        assert_eq!(export2.outcome, RecheckOutcome::Unassessed);
        assert!(export2.note.contains("未评定"));
        assert_eq!(export2.evaluations.len(), 1, "未评定状态下评价记录仍随导出保留");
        assert_eq!(export2.evaluations[0].evaluation_id, "ev-u");
        assert!(!export2.evaluations[0].met);

        // 未评定不得晋升：显式拒绝（unassessed，不是静默放行/失败）
        let promote_un = env.svc.handle_uds(alice, promotion("p-u", no_assess, LibraryStage::Controlled));
        assert!(
            matches!(&promote_un, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with("unassessed")),
            "{promote_un:?}"
        );

        // 补上主管方测评通过结论（带期限）→ 重核/导出转为通过，评价记录仍在历史
        quality_assessment(&mut env.svc, alice, "as-ok", no_assess, AssessmentConclusion::Passed, future);
        let r3 = quality_recheck_of(&mut env.svc, alice, no_assess);
        assert_eq!(r3.outcome, RecheckOutcome::Passed, "{}", r3.summary());
        assert!(!r3.unassessed);
        let export3 = quality_status_of(&mut env.svc, alice, no_assess);
        assert!(!export3.unassessed);
        assert!(export3.note.contains("通过"), "{}", export3.note);
        assert_eq!(export3.evaluations.len(), 1, "历史评价随导出保留");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 归档标签 `reviewed`：同一（条款 × 摘要）重新审签恢复归档为 `reviewed`，旧签署记录
    /// 保留可追溯（不覆盖历史）；首次签署不是重签，不带 `reviewed` 标签。
    #[test]
    fn quality_re_signoff_is_archived_as_reviewed() {
        let mut env = governed_env("quality-resign");
        let alice = scoped_caller(1001);
        let digest = "sha256:artifact-re";
        let future = now_ms() + 3_600_000;

        quality_control_standard(&mut env.svc, alice, "gjb-s", "2024");
        quality_clause(&mut env.svc, alice, "c-s", "gjb-s", "2024");
        // 首次签署：普通签署审计（不带 reviewed 归档标签）
        quality_signoff(&mut env.svc, alice, "c-s", digest, future);
        let first = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == "clause:c-s#signoff")
            .expect("签署须落审计");
        assert!(
            !first.reason.starts_with(AUDIT_LABEL_QUALITY_REVIEWED),
            "首次签署不是重签：{}",
            first.reason
        );
        assert!(first.reason.contains("条款签署"), "{}", first.reason);

        // 重新审签（同一 条款 × 摘要 追加新的有效期）→ 归档 reviewed
        quality_signoff(&mut env.svc, alice, "c-s", digest, future + 60_000);
        let resign = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == "clause:c-s#signoff")
            .expect("重签须落审计");
        assert!(
            resign.reason.starts_with(AUDIT_LABEL_QUALITY_REVIEWED),
            "重新审签恢复须归档 reviewed：{}",
            resign.reason
        );
        assert!(
            resign.reason.contains("重新审签恢复") && resign.reason.contains("旧签署记录留存可追溯"),
            "{}",
            resign.reason
        );
        assert_eq!(
            env.svc
                .standards
                .signoffs
                .iter()
                .filter(|s| s.clause_id == "c-s" && s.digest == digest)
                .count(),
            2,
            "重新审签保留旧签署记录（历史版本不覆盖）"
        );
        // reviewed 标签落盘可检索
        let log = std::fs::read_to_string(env.dir.join("audit.jsonl")).expect("审计流水须落盘");
        assert!(log.contains(&format!("{AUDIT_LABEL_QUALITY_REVIEWED}: ")), "审计流水缺 reviewed 归档标签");
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 未评定显示（I-2）：只读显示面按**已记录的实际签署人**判定签署独立性，
    /// 不按读者身份；未评定显式给出、独立于调用方身份（非 QA 读者 dave 与 QA 读者
    /// alice 看到同一结论）；硬失败与未评定并存时整体未通过但未评定标志仍显式。
    #[test]
    fn quality_display_is_reader_independent_and_unassessed_surfaces_for_non_qa() {
        let mut env = governed_env("quality-display");
        let alice = scoped_caller(1001);
        let carol = scoped_caller(1003);
        let dave = scoped_caller(1004); // proj-a 的 PM（非 QA）
        let erin = scoped_caller(1005);
        let digest1 = "sha256:artifact-disp";
        let digest2 = "sha256:artifact-mixed";
        let future = now_ms() + 3_600_000;

        // ① 缺制度版本 + 尚无任何审批/晋升签署记录：未评定显式给出，签署独立性待签署人判定
        quality_stage(&mut env.svc, erin, digest1);
        quality_mark(&mut env.svc, alice, digest1, ClassificationLevel::Internal);
        let export_by_dave = quality_status_of(&mut env.svc, dave, digest1);
        assert!(export_by_dave.unassessed, "{}", export_by_dave.note);
        assert_eq!(export_by_dave.outcome, RecheckOutcome::Unassessed);
        assert!(export_by_dave.note.contains("未评定"), "{}", export_by_dave.note);
        assert!(
            export_by_dave.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::PendingSigner),
            "尚无签署记录 → 待签署人判定（不按读者身份）：{}",
            export_by_dave.note
        );
        assert!(
            export_by_dave.note.contains("待签署人判定"),
            "note 须给出待签署人判定：{}",
            export_by_dave.note
        );
        let report_by_dave = quality_recheck_of(&mut env.svc, dave, digest1);
        assert!(report_by_dave.unassessed, "{}", report_by_dave.summary());
        assert_eq!(report_by_dave.outcome, RecheckOutcome::Unassessed);
        assert!(report_by_dave.pending_signer, "{}", report_by_dave.summary());
        assert!(
            report_by_dave.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::PendingSigner
                && e.detail.contains("不按读者身份")),
            "{}",
            report_by_dave.summary()
        );
        let dave_status_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("quality-status:alpha:proj-a:{digest1}"))
            .expect("导出须落审计");
        assert!(dave_status_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED), "{}", dave_status_audit.reason);
        let dave_recheck_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("recheck:alpha:proj-a:{digest1}"))
            .expect("重核查询须落审计");
        assert!(dave_recheck_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED), "{}", dave_recheck_audit.reason);
        assert!(
            dave_recheck_audit.reason.contains("待签署人判定"),
            "只读重核审计须写明按已记录签署人/待签署人判定：{}",
            dave_recheck_audit.reason
        );

        // 同一结论对 QA 读者（alice）一致：不随读者身份变化
        let export_by_alice = quality_status_of(&mut env.svc, alice, digest1);
        assert_eq!(export_by_alice.outcome, export_by_dave.outcome);
        assert_eq!(export_by_alice.entries, export_by_dave.entries);
        assert_eq!(export_by_alice.note, export_by_dave.note);
        let report_by_alice = quality_recheck_of(&mut env.svc, alice, digest1);
        assert_eq!(report_by_alice.entries, report_by_dave.entries);
        assert_eq!(report_by_alice.outcome, report_by_dave.outcome);

        // ② 硬失败（缺分级）+ 未评定（缺测评结论）并存：整体未通过，未评定标志仍显式
        quality_control_standard(&mut env.svc, alice, "gjb-d", "2024");
        quality_clause(&mut env.svc, alice, "c-d", "gjb-d", "2024");
        quality_signoff(&mut env.svc, alice, "c-d", digest2, future);
        quality_stage(&mut env.svc, erin, digest2);
        let mixed = quality_recheck_of(&mut env.svc, dave, digest2);
        assert_eq!(mixed.outcome, RecheckOutcome::Failed, "硬失败存在 → 整体未通过：{}", mixed.summary());
        assert!(mixed.unassessed, "缺测评结论仍显式未评定：{}", mixed.summary());
        assert!(mixed.pending_signer, "{}", mixed.summary());
        assert!(
            mixed.entries.iter().any(|e| e.item == RecheckItem::Assessment && e.status == RecheckStatus::Unassessed),
            "{}",
            mixed.summary()
        );
        assert!(
            mixed.entries.iter().any(|e| e.item == RecheckItem::Classification && e.status == RecheckStatus::Failed),
            "{}",
            mixed.summary()
        );
        let mixed_export = quality_status_of(&mut env.svc, dave, digest2);
        assert!(mixed_export.unassessed);
        assert_eq!(mixed_export.outcome, RecheckOutcome::Failed);
        assert!(mixed_export.note.contains("未评定"), "{}", mixed_export.note);
        let mixed_export_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("quality-status:alpha:proj-a:{digest2}"))
            .expect("导出须落审计");
        assert!(
            mixed_export_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED),
            "归档标签顺序 expired → unassessed → 其余：{}",
            mixed_export_audit.reason
        );
        let mixed_recheck_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("recheck:alpha:proj-a:{digest2}"))
            .expect("重核查询须落审计");
        assert!(
            mixed_recheck_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED),
            "归档标签顺序 expired → unassessed → 其余：{}",
            mixed_recheck_audit.reason
        );

        // ③ 补齐分级与测评结论，由独立 QA carol 晋升 → 显示面按已记录签署人 carol 判定
        quality_mark(&mut env.svc, alice, digest2, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-d2", digest2, AssessmentConclusion::Passed, future);
        let promoted = env.svc.handle_uds(carol, promotion("p-d2", digest2, LibraryStage::Controlled));
        assert!(
            matches!(&promoted, FactoryResponse::Promotion { record, report }
                if record.signer == "carol" && record.author == "erin" && report.outcome == RecheckOutcome::Passed),
            "{promoted:?}"
        );
        let export_after = quality_status_of(&mut env.svc, dave, digest2);
        assert!(!export_after.unassessed, "{}", export_after.note);
        assert_eq!(export_after.outcome, RecheckOutcome::Passed, "{}", export_after.note);
        assert!(
            export_after.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::Passed
                && e.detail.contains("签署人 carol 独立于作者 erin")),
            "只读显示按已记录签署人 carol 判定：{}",
            export_after.note
        );
        let report_after = quality_recheck_of(&mut env.svc, dave, digest2);
        assert_eq!(report_after.outcome, RecheckOutcome::Passed, "{}", report_after.summary());
        assert!(!report_after.pending_signer);
        assert_eq!(report_after.entries, export_after.entries);
        let recheck_after_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == format!("recheck:alpha:proj-a:{digest2}"))
            .expect("重核查询须落审计");
        assert!(
            recheck_after_audit.reason.contains("已记录签署人 carol"),
            "只读重核审计须写明实际签署人：{}",
            recheck_after_audit.reason
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 1.06 门禁决策时刻推导（I-3）：晋升产品库时从**最新测试结果**重新推导达标，
    /// 不采信陈旧评价——通过→门禁→更新的失败结果→晋升被拒；复测通过但未重跑门禁
    /// （评价证据引用陈旧）同样被拒；重跑门禁后放行。
    #[test]
    fn quality_stale_evaluation_does_not_release_to_product() {
        let mut env = governed_env("quality-stale");
        let alice = scoped_caller(1001);
        let erin = scoped_caller(1005);
        let digest = "sha256:artifact-stale";
        let digest2 = "sha256:artifact-stale2";
        let future = now_ms() + 3_600_000;

        quality_control_standard(&mut env.svc, alice, "gjb-st", "2024");
        quality_clause(&mut env.svc, alice, "c-st", "gjb-st", "2024");
        quality_signoff(&mut env.svc, alice, "c-st", digest, future);
        quality_stage(&mut env.svc, erin, digest);
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-st", digest, AssessmentConclusion::Passed, future);
        quality_test_result(&mut env.svc, alice, "tr-1-pass", digest, 0, &[("t-1", true), ("t-2", true)]);
        let gate = quality_gate(&mut env.svc, alice, "ev-1-pass", digest);
        assert!(gate.met, "首次测试全过 → 评价达标：{gate:?}");
        let first = env.svc.handle_uds(alice, promotion("p-c", digest, LibraryStage::Controlled));
        assert!(matches!(&first, FactoryResponse::Promotion { .. }), "{first:?}");

        // 复测回归：更新的失败结果（进程退出码 0），未重跑门禁 → 晋升产品库被拒
        quality_test_result(&mut env.svc, alice, "tr-2-regress", digest, 0, &[("t-1", true), ("t-2", false)]);
        let blocked = env.svc.handle_uds(alice, promotion("p-p1", digest, LibraryStage::Product));
        assert!(
            matches!(&blocked, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED)
                    && message.contains("tr-2-regress") && message.contains("不采信陈旧评价")),
            "{blocked:?}"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "proj-a", digest).map(|e| e.stage),
            Some(LibraryStage::Controlled),
            "被拒不得改变当前阶段"
        );
        let blocked_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-p1")
            .expect("发布阻断须落否认审计");
        assert!(blocked_audit.reason.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED), "{}", blocked_audit.reason);

        // 重跑门禁仍未达标 → 最新评价未达标，仍阻断
        let gate_regress = quality_gate(&mut env.svc, alice, "ev-2-regress", digest);
        assert!(!gate_regress.met, "{gate_regress:?}");
        let still_blocked = env.svc.handle_uds(alice, promotion("p-p2", digest, LibraryStage::Product));
        assert!(
            matches!(&still_blocked, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED)
                    && message.contains("tr-2-regress") && message.contains("未达标")),
            "{still_blocked:?}"
        );

        // 新的全过结果 + 重跑门禁（证据引用对齐最新结果）→ 放行
        quality_test_result(&mut env.svc, alice, "tr-3-pass", digest, 0, &[("t-1", true), ("t-2", true)]);
        let gate_pass = quality_gate(&mut env.svc, alice, "ev-3-pass", digest);
        assert!(gate_pass.met, "{gate_pass:?}");
        let released = env.svc.handle_uds(alice, promotion("p-p3", digest, LibraryStage::Product));
        assert!(
            matches!(&released, FactoryResponse::Promotion { record, report }
                if record.to_stage == LibraryStage::Product && report.outcome == RecheckOutcome::Passed),
            "{released:?}"
        );

        // 第二个制品：达标评价后又登记更新的结果（即使全过）但未重跑门禁 → 评价已陈旧，阻断
        quality_signoff(&mut env.svc, alice, "c-st", digest2, future);
        quality_stage(&mut env.svc, erin, digest2);
        quality_mark(&mut env.svc, alice, digest2, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-st2", digest2, AssessmentConclusion::Passed, future);
        quality_test_result(&mut env.svc, alice, "tr-a1-pass", digest2, 0, &[("t-1", true)]);
        let gate_a1 = quality_gate(&mut env.svc, alice, "ev-a1-pass", digest2);
        assert!(gate_a1.met, "{gate_a1:?}");
        let a_ctrl = env.svc.handle_uds(alice, promotion("p-a-c", digest2, LibraryStage::Controlled));
        assert!(matches!(&a_ctrl, FactoryResponse::Promotion { .. }), "{a_ctrl:?}");
        quality_test_result(&mut env.svc, alice, "tr-a2-pass", digest2, 0, &[("t-1", true)]);
        let stale = env.svc.handle_uds(alice, promotion("p-a-p", digest2, LibraryStage::Product));
        assert!(
            matches!(&stale, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_TEST_GATE_BLOCKED)
                    && message.contains("评价已陈旧") && message.contains("tr-a2-pass")),
            "{stale:?}"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "proj-a", digest2).map(|e| e.stage),
            Some(LibraryStage::Controlled),
            "陈旧评价不得放行产品库"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 作者基准（I-4）：入库登记的作者取认证调用方，不接受自报作者——伪造作者被拒
    /// 且不落库；自报作者与调用方不一致即拒绝，省略则取调用方；自签被拒（不得签署自己），
    /// 独立 QA 晋升通过且记录作者 = 入库登记人；只读显示按已记录签署人判定。
    #[test]
    fn quality_stage_author_is_the_authenticated_caller() {
        let mut env = governed_env("quality-author");
        let alice = scoped_caller(1001);
        let carol = scoped_caller(1003);
        let erin = scoped_caller(1005);
        let digest = "sha256:artifact-forged";
        let omitted = "sha256:artifact-omit";
        let future = now_ms() + 3_600_000;

        quality_control_standard(&mut env.svc, alice, "gjb-f", "2024");
        quality_clause(&mut env.svc, alice, "c-f", "gjb-f", "2024");
        quality_signoff(&mut env.svc, alice, "c-f", digest, future);

        // 伪造作者：carol（QA）把作者写成 erin 登记 → 拒绝（作者基准取认证调用方），不落库
        let forged = env.svc.handle_uds(
            carol,
            FactoryRequest::PromotionStageRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                author: "erin".into(),
            },
        );
        assert!(
            matches!(&forged, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("作者基准") && message.contains("erin")),
            "{forged:?}"
        );
        assert!(env.svc.promotions.stage_entries.is_empty(), "伪造作者不得入库");
        let forged_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == format!("stage:alpha:proj-a:{digest}"))
            .expect("伪造作者拒绝须落否认审计");
        assert!(
            forged_audit.reason.starts_with(AUDIT_LABEL_PROMOTION_REJECTED),
            "{}",
            forged_audit.reason
        );

        // 自报作者与认证调用方一致（carol 写 carol）→ 接受；作者 = carol
        let own = env.svc.handle_uds(
            carol,
            FactoryRequest::PromotionStageRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                author: "carol".into(),
            },
        );
        match &own {
            FactoryResponse::StageEntry(entry) => {
                assert_eq!(entry.author, "carol", "作者 = 认证调用方");
                assert_eq!(entry.registered_by, "carol");
            }
            other => panic!("预期 StageEntry，得到 {other:?}"),
        }
        // 省略作者字段（空串）→ 同样取认证调用方（另一摘要由 erin 登记）
        quality_signoff(&mut env.svc, alice, "c-f", omitted, future);
        let omitted_entry = env.svc.handle_uds(
            erin,
            FactoryRequest::PromotionStageRegister {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: omitted.into(),
                author: String::new(),
            },
        );
        match &omitted_entry {
            FactoryResponse::StageEntry(entry) => {
                assert_eq!(entry.author, "erin", "省略作者 → 取认证调用方");
                assert_eq!(entry.registered_by, "erin");
            }
            other => panic!("预期 StageEntry，得到 {other:?}"),
        }

        // 自签被拒：carol（作者）晋升自己登记的制品 → 签署独立性未通过（不得签署自己）
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-f", digest, AssessmentConclusion::Passed, future);
        let self_promote = env.svc.handle_uds(carol, promotion("p-self", digest, LibraryStage::Controlled));
        assert!(
            matches!(&self_promote, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("签署独立性=未通过") && message.contains("不得签署自己")),
            "{self_promote:?}"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "proj-a", digest).map(|e| e.stage),
            Some(LibraryStage::Dev),
            "自签拒绝不得改变当前阶段"
        );
        assert!(env.svc.promotions.promotions.is_empty(), "自签拒绝不得落晋升台账");

        // 独立 QA alice（在岗 QA，非作者）晋升 → 通过；记录的 author 仍是 carol（入库登记的作者）
        let ok = env.svc.handle_uds(alice, promotion("p-ok", digest, LibraryStage::Controlled));
        match &ok {
            FactoryResponse::Promotion { record, report } => {
                assert_eq!(record.author, "carol", "作者基准 = 入库登记人，自报作者不生效");
                assert_eq!(record.signer, "alice");
                assert_eq!(report.outcome, RecheckOutcome::Passed, "{}", report.summary());
                assert!(
                    report.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                        && e.status == RecheckStatus::Passed
                        && e.detail.contains("签署人 alice 独立于作者 carol")),
                    "{}",
                    report.summary()
                );
            }
            other => panic!("预期 Promotion，得到 {other:?}"),
        }
        // 只读显示面按已记录签署人 alice 判定：非 QA 读者 erin 读取也不会把签署独立性判成失败
        let export = quality_status_of(&mut env.svc, erin, digest);
        assert_eq!(export.outcome, RecheckOutcome::Passed, "{}", export.note);
        assert!(
            export.entries.iter().any(|e| e.item == RecheckItem::SignerIndependence
                && e.status == RecheckStatus::Passed
                && e.detail.contains("签署人 alice 独立于作者 carol")),
            "{}",
            export.note
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 跨空间晋升（I-5）：目标库已有阶段条目时，回退（目标库阶段 ≥ 请求阶段）与目标库
    /// 越级（请求阶段 > 目标库阶段 + 1）都在决策前拒绝，不覆盖目标库条目；正常的逐级跨空间
    /// 发布（源库开发库 → 目标库受控库，带有效期内跨域授权）通过，源库条目保留。
    #[test]
    fn quality_cross_space_promotion_never_demotes_or_skips_target_stage() {
        let mut env = governed_env("quality-cross-space");
        let alice = scoped_caller(1001);
        let erin = scoped_caller(1005);
        let future = now_ms() + 3_600_000;

        // 同一组织 alpha 下再建一个项目空间 rel-a（dept-a 子空间），成员表追加 rel-a 条目
        let mut rel = sample_space("rel-a");
        rel.kind = SpaceKind::Project;
        rel.parent_id = Some("dept-a".into());
        assert!(matches!(
            env.svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(rel)),
            FactoryResponse::Ok
        ));
        let mut members = standard_members();
        members.extend([
            ("alpha", "rel-a", "alice", "qa", 1, None),
            ("alpha", "rel-a", "carol", "qa", 1, None),
            ("alpha", "rel-a", "dave", "pm", 1, None),
            ("alpha", "rel-a", "erin", "dev", 1, None),
        ]);
        write_memberships_file(&env.memberships_path, &members);

        let demote = "sha256:artifact-demote";
        let skip = "sha256:artifact-skip";
        let stepwise = "sha256:artifact-stepwise";
        quality_control_standard_in(&mut env.svc, alice, "gjb-x", "2024", "proj-a");
        quality_control_standard_in(&mut env.svc, alice, "gjb-xr", "2024", "rel-a");
        quality_clause(&mut env.svc, alice, "c-x", "gjb-x", "2024");
        quality_clause(&mut env.svc, alice, "c-xr", "gjb-xr", "2024");
        for d in [demote, skip, stepwise] {
            quality_signoff(&mut env.svc, alice, "c-x", d, future);
            quality_stage_in(&mut env.svc, erin, "proj-a", d);
            quality_stage_in(&mut env.svc, erin, "rel-a", d);
        }

        // 场景 A（回退）：目标库 rel-a 已在产品库（域内逐级），源空间 proj-a 仍在开发库
        quality_signoff(&mut env.svc, alice, "c-xr", demote, future);
        quality_mark_in(&mut env.svc, alice, "rel-a", demote, ClassificationLevel::Internal);
        quality_assessment_in(&mut env.svc, alice, "rel-a", "as-rl", demote, AssessmentConclusion::Passed, future);
        quality_test_result_in(&mut env.svc, alice, "rel-a", "tr-rl1", demote, 0, &[("t-1", true)]);
        let gate_rl = quality_gate_in(&mut env.svc, alice, "rel-a", "ev-rl1", demote);
        assert!(gate_rl.met, "{gate_rl:?}");
        let rl_c = env.svc.handle_uds(alice, promotion_in("p-rl-c", "rel-a", None, demote, LibraryStage::Controlled));
        assert!(
            matches!(&rl_c, FactoryResponse::Promotion { record, .. } if record.to_stage == LibraryStage::Controlled),
            "{rl_c:?}"
        );
        let rl_p = env.svc.handle_uds(alice, promotion_in("p-rl-p", "rel-a", None, demote, LibraryStage::Product));
        assert!(
            matches!(&rl_p, FactoryResponse::Promotion { record, .. } if record.to_stage == LibraryStage::Product),
            "{rl_p:?}"
        );
        let cd_x = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-x".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: Some("proj-a".into()),
                artifact_digest: demote.into(),
                reason: "跨空间发布".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(cd_x, FactoryResponse::CrossDomainApproval(_)), "{cd_x:?}");
        // proj-a（开发库）→ rel-a 受控库：目标库已在产品库 → 拒绝（不得回退/覆盖目标库条目）
        let demoted = env.svc.handle_uds(
            alice,
            promotion_in("p-demote", "proj-a", Some("rel-a"), demote, LibraryStage::Controlled),
        );
        assert!(
            matches!(&demoted, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("目标库阶段冲突") && message.contains("不得回退")),
            "{demoted:?}"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "rel-a", demote).map(|e| e.stage),
            Some(LibraryStage::Product),
            "目标库条目不得被回退覆盖"
        );
        let demote_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-demote")
            .expect("目标库回退拒绝须落否认审计");
        assert!(demote_audit.reason.contains("目标库阶段冲突"), "{}", demote_audit.reason);

        // 场景 B（目标库越级）：源空间 proj-a 逐级到受控库且评价达标，目标库 rel-a 在开发库
        quality_mark(&mut env.svc, alice, skip, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-sk", skip, AssessmentConclusion::Passed, future);
        quality_test_result(&mut env.svc, alice, "tr-sk1", skip, 0, &[("t-1", true)]);
        let gate_sk = quality_gate(&mut env.svc, alice, "ev-sk1", skip);
        assert!(gate_sk.met, "{gate_sk:?}");
        let sk_c = env.svc.handle_uds(alice, promotion("p-sk-c", skip, LibraryStage::Controlled));
        assert!(matches!(&sk_c, FactoryResponse::Promotion { .. }), "{sk_c:?}");
        let cd_y = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-y".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: Some("proj-a".into()),
                artifact_digest: skip.into(),
                reason: "跨空间发布".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(cd_y, FactoryResponse::CrossDomainApproval(_)), "{cd_y:?}");
        let skipped = env.svc.handle_uds(
            alice,
            promotion_in("p-skip", "proj-a", Some("rel-a"), skip, LibraryStage::Product),
        );
        assert!(
            matches!(&skipped, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("越级") && message.contains("目标库")),
            "{skipped:?}"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "rel-a", skip).map(|e| e.stage),
            Some(LibraryStage::Dev),
            "目标库条目保持开发库，不被越级覆盖"
        );
        let skip_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "promotion:p-skip")
            .expect("目标库越级拒绝须落否认审计");
        assert!(skip_audit.reason.contains("越级"), "{}", skip_audit.reason);

        // 场景 C（正常逐级跨空间）：proj-a 开发库 → rel-a 受控库通过；源库条目保留在开发库
        quality_mark(&mut env.svc, alice, stepwise, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-sw", stepwise, AssessmentConclusion::Passed, future);
        let cd_z = env.svc.handle_uds(
            alice,
            FactoryRequest::CrossDomainApprove {
                approval_id: "cd-z".into(),
                organization: "alpha".into(),
                space_id: "rel-a".into(),
                from_space_id: Some("proj-a".into()),
                artifact_digest: stepwise.into(),
                reason: "跨空间发布".into(),
                valid_until_ms: future,
            },
        );
        assert!(matches!(cd_z, FactoryResponse::CrossDomainApproval(_)), "{cd_z:?}");
        let stepped = env.svc.handle_uds(
            alice,
            promotion_in("p-step-c", "proj-a", Some("rel-a"), stepwise, LibraryStage::Controlled),
        );
        match &stepped {
            FactoryResponse::Promotion { record, report } => {
                assert_eq!(record.space_id, "proj-a");
                assert_eq!(record.target_space_id, "rel-a");
                assert!(record.cross_domain);
                assert_eq!(report.outcome, RecheckOutcome::Passed, "{}", report.summary());
                assert!(
                    report.entries.iter().any(|e| e.item == RecheckItem::CrossDomain
                        && e.status == RecheckStatus::Passed
                        && e.detail.contains("cd-z")),
                    "{}",
                    report.summary()
                );
            }
            other => panic!("预期 Promotion，得到 {other:?}"),
        }
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "rel-a", stepwise).map(|e| e.stage),
            Some(LibraryStage::Controlled),
            "目标库条目推进到受控库"
        );
        assert_eq!(
            env.svc.promotions.stage_of("alpha", "proj-a", stepwise).map(|e| e.stage),
            Some(LibraryStage::Dev),
            "源库条目保留（跨空间晋升不改变源库阶段）"
        );
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    /// 09.3 审批时刻重核（I-1）：带摘要的 09.3 审批条目在决策时刻按同一 `recheck` 重算
    /// （批准人 = 认证调用方，作者 = 入库登记）；非 Passed（缺制度版本未评定 / 过期例外
    /// expired / 自签）拒绝审批并落否认审计，不落审批记录。05 工单门禁与 07 模板审批节点
    /// 一旦绑定制品摘要，审批动作同样在决策时刻强制重核；未绑定沿用 05/07 既有语义。
    /// 重启（WAL 重放）后审批记录与绑定一致。
    #[test]
    fn quality_approval_rechecks_at_decision_time_and_blocks_gate_approval() {
        use factory_core::workflow_template::TemplateEdge;

        let mut env = governed_env("quality-approval");
        let alice = scoped_caller(1001);
        let carol = scoped_caller(1003);
        let erin = scoped_caller(1005);
        let digest = "sha256:artifact-ap";
        let future = now_ms() + 3_600_000;
        let approve_req = |id: &str, digest: &str, subject: &str| FactoryRequest::QualityApprove {
            approval_id: id.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: None,
            artifact_digest: digest.into(),
            object_type: "software".into(),
            subject: subject.into(),
        };

        // ① 缺制度版本（未评定）+ 尚无签署记录 → 拒绝审批，不落审批记录
        quality_stage(&mut env.svc, erin, digest);
        quality_mark(&mut env.svc, alice, digest, ClassificationLevel::Internal);
        let unassessed = env.svc.handle_uds(carol, approve_req("ap-un", digest, "设计门禁审批"));
        assert!(
            matches!(&unassessed, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_UNASSESSED)
                    && message.contains("未评定") && message.contains("缺制度版本")
                    && message.contains("审批时刻重核未通过")),
            "{unassessed:?}"
        );
        assert!(env.svc.promotions.approvals.is_empty(), "未评定拒绝审批不得落审批记录");
        let un_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "approval:alpha:proj-a:ap-un")
            .expect("审批拒绝须落否认审计");
        assert!(un_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED), "{}", un_audit.reason);

        // ② 05 工单门禁绑定摘要后：门禁审批在决策时刻强制重核（缺制度版本 → 拒绝，工单保持待审）
        scoped_to_gate(&mut env.svc, 1001, "wf-q", &env.ws);
        let bind = env.svc.handle_uds(
            alice,
            FactoryRequest::ApprovalObjectBind {
                object_kind: ApprovalObjectKind::WorkflowGate,
                object_id: "wf-q".into(),
                step_id: None,
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
            },
        );
        assert!(
            matches!(&bind, FactoryResponse::ApprovalBinding(b)
                if b.kind == ApprovalObjectKind::WorkflowGate
                    && b.object_id == "wf-q"
                    && b.artifact_digest == digest
                    && b.bound_by == "alice"),
            "{bind:?}"
        );
        // 重复绑定 / 绑定对象不存在 → 拒绝
        let dup_bind = env.svc.handle_uds(
            alice,
            FactoryRequest::ApprovalObjectBind {
                object_kind: ApprovalObjectKind::WorkflowGate,
                object_id: "wf-q".into(),
                step_id: None,
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
            },
        );
        assert!(
            matches!(&dup_bind, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("拒绝重复绑定")),
            "{dup_bind:?}"
        );
        let missing_bind = env.svc.handle_uds(
            alice,
            FactoryRequest::ApprovalObjectBind {
                object_kind: ApprovalObjectKind::WorkflowGate,
                object_id: "wf-none".into(),
                step_id: None,
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: digest.into(),
            },
        );
        assert!(
            matches!(&missing_bind, FactoryResponse::Err { code, .. } if *code == abi::ESRCH),
            "{missing_bind:?}"
        );
        let gate_un = env.svc.handle_uds(carol, FactoryRequest::WorkflowApproveGate { id: "wf-q".into() });
        assert!(
            matches!(&gate_un, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.starts_with(AUDIT_LABEL_UNASSESSED)
                    && message.contains("审批时刻重核未通过")),
            "{gate_un:?}"
        );
        assert!(
            matches!(env.svc.workflows.get("wf-q").map(|w| &w.status), Some(WorkItemStatus::AwaitingApproval { .. })),
            "重核未通过不得放行工单门禁"
        );
        let gate_un_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "gate:wf-q")
            .expect("门禁审批重核拒绝须落否认审计");
        assert!(gate_un_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED), "{}", gate_un_audit.reason);

        // ③ 补齐制度 + 条款签署 + 测评结论，注入已过期的 09.2 例外（只读注入，不落盘）→ expired 拒绝
        quality_control_standard(&mut env.svc, alice, "gjb-ap", "2024");
        quality_clause(&mut env.svc, alice, "c-ap", "gjb-ap", "2024");
        quality_signoff(&mut env.svc, alice, "c-ap", digest, future);
        quality_assessment(&mut env.svc, alice, "as-ap", digest, AssessmentConclusion::Passed, future);
        let expired_at = now_ms().saturating_sub(1_000);
        env.svc.provenance.exceptions.insert(
            "exc-ap".into(),
            factory_core::provenance::ProvenanceException {
                exception_id: "exc-ap".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                requirement: "binding:source_commit".into(),
                reason: "expired waiver".into(),
                approved_by: "alice".into(),
                valid_until_ms: expired_at,
                at_ms: expired_at.saturating_sub(1_000),
            },
        );
        let expired = env.svc.handle_uds(carol, approve_req("ap-exp", digest, "设计门禁审批"));
        assert!(
            matches!(&expired, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)
                    && message.contains("例外期限")),
            "{expired:?}"
        );
        let gate_exp = env.svc.handle_uds(carol, FactoryRequest::WorkflowApproveGate { id: "wf-q".into() });
        assert!(
            matches!(&gate_exp, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.starts_with(AUDIT_LABEL_QUALITY_EXPIRED)),
            "{gate_exp:?}"
        );
        assert!(
            matches!(env.svc.workflows.get("wf-q").map(|w| &w.status), Some(WorkItemStatus::AwaitingApproval { .. })),
            "过期例外不得放行工单门禁"
        );

        // ④ 过期例外不再被依赖（移除该注入例外）→ 审批时刻重核通过：审批记录落账、门禁放行
        env.svc.provenance.exceptions.remove("exc-ap");
        let approved = env.svc.handle_uds(carol, approve_req("ap-ok", digest, "设计门禁审批"));
        match &approved {
            FactoryResponse::Approval { record, report } => {
                assert_eq!(record.approval_id, "ap-ok");
                assert_eq!(record.approver, "carol", "批准人 = 认证调用方");
                assert_eq!(record.author, "erin", "作者取入库登记，不采信调用方");
                assert_eq!(record.recheck_summary, report.summary());
                assert_eq!(report.outcome, RecheckOutcome::Passed, "{}", report.summary());
            }
            other => panic!("预期 Approval，得到 {other:?}"),
        }
        assert_eq!(env.svc.promotions.approvals.len(), 1);
        let gate_ok = env.svc.handle_uds(carol, FactoryRequest::WorkflowApproveGate { id: "wf-q".into() });
        assert!(
            matches!(&gate_ok, FactoryResponse::Workflow(w) if matches!(w.status, WorkItemStatus::Running { .. })),
            "{gate_ok:?}"
        );
        let gate_ok_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| a.allowed && a.target == "gate:wf-q" && a.reason.starts_with(AUDIT_LABEL_QUALITY_EVIDENCE))
            .expect("门禁审批重核通过须落 evidence 审计");
        assert!(
            gate_ok_audit.reason.contains("审批时刻重核通过"),
            "{}",
            gate_ok_audit.reason
        );
        // 未绑定的工单门禁沿用 05 既有语义（不触发 09.3 审批重核）
        scoped_to_gate(&mut env.svc, 1001, "wf-free", &env.ws);
        let free = env.svc.handle_uds(carol, FactoryRequest::WorkflowApproveGate { id: "wf-free".into() });
        assert!(matches!(&free, FactoryResponse::Workflow(_)), "{free:?}");
        assert!(
            !env.svc
                .audits
                .iter()
                .any(|a| a.target == "gate:wf-free" && a.reason.contains("审批时刻重核")),
            "未绑定门禁不触发 09.3 审批重核（05 语义不变）"
        );

        // ⑤ 自签：carol（QA）登记自己的制品并自批 → 拒绝（不得签署自己）；独立 QA alice 批准通过
        let own = "sha256:artifact-own";
        quality_signoff(&mut env.svc, alice, "c-ap", own, future);
        quality_stage(&mut env.svc, carol, own);
        quality_mark(&mut env.svc, alice, own, ClassificationLevel::Internal);
        quality_assessment(&mut env.svc, alice, "as-own", own, AssessmentConclusion::Passed, future);
        let self_ap = env.svc.handle_uds(carol, approve_req("ap-self", own, "自签审批"));
        assert!(
            matches!(&self_ap, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("签署独立性=未通过")
                    && message.contains("不得签署自己")),
            "{self_ap:?}"
        );
        assert_eq!(env.svc.promotions.approvals.len(), 1, "自签拒绝不得落审批记录");
        let ok_own = env.svc.handle_uds(alice, approve_req("ap-own", own, "独立 QA 审批"));
        assert!(
            matches!(&ok_own, FactoryResponse::Approval { record, report }
                if record.approver == "alice" && record.author == "carol"
                    && report.outcome == RecheckOutcome::Passed),
            "{ok_own:?}"
        );
        assert_eq!(env.svc.promotions.approvals.len(), 2);

        // ⑥ 07 模板审批节点绑定：节点审批同样在决策时刻强制重核（缺测评结论未评定 → 拒绝；补齐 → 放行）
        let tpl_digest = "sha256:artifact-tpl";
        quality_stage(&mut env.svc, erin, tpl_digest);
        quality_signoff(&mut env.svc, alice, "c-ap", tpl_digest, future);
        quality_mark(&mut env.svc, alice, tpl_digest, ClassificationLevel::Internal);
        register_template(
            &mut env,
            WorkflowTemplate {
                id: "tpl-q".into(),
                version: "1.0.0".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                nodes: vec![
                    role_node("start", &[], None, false, None),
                    role_node("review", &["start"], None, true, None),
                ],
                edges: vec![TemplateEdge { from: "start".into(), to: "review".into() }],
            },
        );
        start_instance(&mut env, "inst-q", "tpl-q");
        let done = |svc: &mut FactoryService<MockRuntimeClient, MockExec>, step: &str| {
            svc.handle_uds(
                scoped_caller(1001),
                FactoryRequest::TemplateNodeComplete { instance_id: "inst-q".into(), step_id: step.into() },
            )
        };
        let FactoryResponse::TemplateInstance(inst) = done(&mut env.svc, "start") else {
            panic!("推进 start 失败")
        };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::Running);
        let FactoryResponse::TemplateInstance(inst) = done(&mut env.svc, "review") else {
            panic!("推进 review 失败")
        };
        assert_eq!(inst.nodes["review"].status, TemplateNodeStatus::AwaitingApproval);
        // 模板审批节点绑定必须指明步骤
        let no_step = env.svc.handle_uds(
            alice,
            FactoryRequest::ApprovalObjectBind {
                object_kind: ApprovalObjectKind::TemplateNode,
                object_id: "inst-q".into(),
                step_id: None,
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: tpl_digest.into(),
            },
        );
        assert!(
            matches!(&no_step, FactoryResponse::Err { code, message }
                if *code == abi::EINVAL && message.contains("步骤")),
            "{no_step:?}"
        );
        let bind_tpl = env.svc.handle_uds(
            alice,
            FactoryRequest::ApprovalObjectBind {
                object_kind: ApprovalObjectKind::TemplateNode,
                object_id: "inst-q".into(),
                step_id: Some("review".into()),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "software".into(),
                artifact_digest: tpl_digest.into(),
            },
        );
        assert!(
            matches!(&bind_tpl, FactoryResponse::ApprovalBinding(b)
                if b.step_id.as_deref() == Some("review") && b.artifact_digest == tpl_digest),
            "{bind_tpl:?}"
        );
        let node_un = env.svc.handle_uds(
            carol,
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-q".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&node_un, FactoryResponse::Err { code, message }
                if *code == abi::EPERM && message.starts_with(AUDIT_LABEL_UNASSESSED)
                    && message.contains("审批时刻重核未通过") && message.contains("缺主管方测评结论")),
            "{node_un:?}"
        );
        assert_eq!(
            env.svc.template_instances.get("inst-q").map(|i| i.nodes["review"].status.clone()),
            Some(TemplateNodeStatus::AwaitingApproval),
            "重核未通过不得放行模板审批节点"
        );
        let node_un_audit = env
            .svc
            .audits
            .iter()
            .rev()
            .find(|a| !a.allowed && a.target == "instance:inst-q#review")
            .expect("节点审批重核拒绝须落否认审计");
        assert!(node_un_audit.reason.starts_with(AUDIT_LABEL_UNASSESSED), "{}", node_un_audit.reason);
        quality_assessment(&mut env.svc, alice, "as-tpl", tpl_digest, AssessmentConclusion::Passed, future);
        let node_ok = env.svc.handle_uds(
            carol,
            FactoryRequest::TemplateNodeApprove { instance_id: "inst-q".into(), step_id: "review".into() },
        );
        assert!(
            matches!(&node_ok, FactoryResponse::TemplateInstance(i)
                if i.nodes["review"].status == TemplateNodeStatus::Completed),
            "{node_ok:?}"
        );

        // 角色闸门：Developer 无批准类动作；审批拒绝也落审计
        let dev_denied = env.svc.handle_uds(erin, approve_req("ap-dev", digest, "越权审批"));
        assert!(
            matches!(&dev_denied, FactoryResponse::Err { code, .. } if *code == abi::EPERM),
            "{dev_denied:?}"
        );

        // 重启（WAL 重放）一致：审批记录与审批对象绑定一致
        let mut restarted = restart_governed(&env);
        assert_eq!(restarted.promotions.approvals, env.svc.promotions.approvals, "重启后审批记录一致");
        assert_eq!(
            restarted.promotions.approval_bindings, env.svc.promotions.approval_bindings,
            "重启后审批对象绑定一致"
        );
        assert_eq!(restarted.promotions.approval_bindings.len(), 2);
        let after_restart = restarted.handle_uds(carol, approve_req("ap-after", digest, "重启后审批"));
        assert!(matches!(after_restart, FactoryResponse::Approval { .. }), "{after_restart:?}");
        let _ = std::fs::remove_dir_all(&env.dir);
    }
}
