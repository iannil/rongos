//! 生产级崩溃可恢复存储（P1）：
//! 纯 Rust append-only JSONL WAL（O_APPEND + sync_data）+ 原子快照（tmp + sync_all + rename），
//! 容忍崩溃截断尾行，与 `gateway/src/ledger.rs` 保持一致的零外部 C 依赖高可靠纪律。

use crate::assets::{AssetCatalog, AssetRecord};
use crate::blueprint::{BlueprintStore, BlueprintWalOp};
use crate::market::{
    AcceptanceRecord, ComponentVersion, ConsumptionInput, EncapsulationInput, GrantRecord,
    LegacySupplement, LicenseRef, MarketStore, QualityRef, SourceRef, UsageRecord,
};
use crate::build::{
    BuildContext, BuildStore, CaseInput, CodeChange, ContextSource, IsolatedBuildInput, LowCodePreview,
    ProjectRecord, RegressionDirection, RunInput, StateAction,
};
use crate::budget::BudgetStore;
use crate::change::ChangeStore;
use crate::countersign::{CountersignLedger, CountersignRecord};
use crate::design::{
    BindingTarget, CandidateContent, DesignCandidate, DesignStore, DependentKind, DependentRecord,
    ElementLink, InterfaceDirection, InterfaceRecord, InterfaceRef, ModelerReceipt, ReviewConclusion,
    UiPrototype, ViewElement,
};
use crate::revocation::{RevocationKey, RevocationWatermark};
use crate::compliance::ReqSpecialist;
use crate::firmware::{FirmwareStore, FirmwareWalOp};
use crate::planning::{DispatchAction, DraftSection, PlanStore};
use crate::preview::{PreviewStore, PreviewWalOp, RevocationNotice};
use crate::promotion::{
    ApprovalBinding, ApprovalRequest, AssessmentRecord, AssuranceMaterials, AssuranceScopeConfirmation,
    ClassificationMark, CrossDomainApproval, PolicyVersionRecord, PromotionRequest, PromotionStore,
    ReplayAuthorization, StageEntry, TestResultRecord,
};
use crate::provenance::{
    ProvenanceBinding, ProvenanceException, ProvenanceStore, RulePack, SignaturePolicyRecord,
    SignatureSubmission, SignerRevocationRecord, ToolIdentity,
};
use crate::release::{PipelineFailure, ReleaseRecord, ReleaseStore};
use crate::rollout::{
    BatchRecord, BatchState, EnvironmentRecord, PlanRecord, RollbackPoint, RolloutReceipt,
    RolloutStore,
};
use crate::incident::{
    FixRecord, IncidentEvent, IncidentEvidence, IncidentReport, IncidentStore, KnowledgeEntry,
    TimelineEntry,
};
use crate::requirements::{
    AdjudicationOutcome, ItemPlan, ReportRecord, RequirementSetRecord, RequirementStore,
};
use crate::scheduler::{
    LeaseRecord, LeaseState, NodeRecord, NodeState, TaskRecord, TaskResult, TaskState, TeamProfile,
};
use crate::space::{Space, SpaceKind, SpaceStore};
use crate::standards::{
    Adjudication, Clause, ClauseSignoff, EvidenceRecord, ExportTemplate, StandardRecord,
    StandardsStore,
};
use crate::compliance::SrsInput;
use crate::tickets::{Ticket, TicketStore};
use crate::workflow::{AgentExit, ArtifactRef, StageEvent, WorkItem, WorkItemStatus, WorkflowStore};
use crate::workflow_event::{DeliveredPage, EventSubscription, PageReceipt, WorkflowEvent, WorkflowEventLog};
use crate::workflow_template::{TemplateInstance, TemplateStore, WorkflowTemplate};
use crate::roles::Stage;
use abi::Aid;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COMPACTION_SEQ: AtomicU64 = AtomicU64::new(0);

/// 压缩标记 ID：时间戳 + 进程号 + 进程内序号，进程内唯一。
fn new_compaction_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    format!("{ms}-{}-{}", std::process::id(), COMPACTION_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 压缩标记行 `{"__compacted__":"<id>"}`，只用于重放定位，永不进入 `apply`。
#[derive(Serialize, Deserialize)]
struct CompactionMarker {
    #[serde(rename = "__compacted__")]
    id: String,
}

/// fsync 父目录，让 rename 的结果落盘；路径没有父目录时跳过。
fn fsync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}

/// 一条工具授权的持久化形态。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolGrantRecord {
    pub slots: Vec<String>,
    pub workspace: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FactoryStateSnapshot {
    pub spaces: SpaceStore,
    pub workflows: WorkflowStore,
    pub assets: AssetCatalog,
    pub tickets: TicketStore,
    /// 部门预算池与已归档空间的归属；旧快照没有这个字段。
    #[serde(default)]
    pub budgets: BudgetStore,
    /// 各 aid 的工具授权；旧快照没有这个字段。
    #[serde(default)]
    pub tool_grants: BTreeMap<Aid, ToolGrantRecord>,
    /// 产生本快照的那次压缩的 ID；旧快照没有这个字段。
    #[serde(default)]
    pub compaction_id: Option<String>,
    /// 05.3 岗位会签台账；旧快照没有这个字段。
    #[serde(default)]
    pub countersigns: CountersignLedger,
    /// 05.3 撤销水位（只增不减）；旧快照没有这个字段。
    #[serde(default)]
    pub revocations: RevocationWatermark,
    /// 曾加载过成员源。仅有旧标记时，比对基线为空，已有撤销水位仍生效。
    #[serde(default)]
    pub memberships_configured: bool,
    /// 只供撤销比对的岗位键、版本和任期，不含组织映射或认证凭据。
    #[serde(default)]
    pub membership_baseline: Vec<crate::membership::MembershipRecord>,
    /// 07.1 版本化流程模板注册表；旧快照没有这个字段。
    #[serde(default)]
    pub templates: TemplateStore,
    /// 07.1 模板实例（按实例 ID 保存，含内嵌模板定义、节点状态、事件与审计）；
    /// 旧快照没有这个字段。
    #[serde(default)]
    pub template_instances: BTreeMap<String, TemplateInstance>,
    /// 07.2 已提交事件的对外日志（outbox：事件 + 幂等回执）；旧快照没有这个字段。
    #[serde(default)]
    pub events: WorkflowEventLog,
    /// 06.1 需求集（按 组织@需求集:版本 键保存）；旧快照没有这个字段。
    #[serde(default)]
    pub requirements: RequirementStore,
    /// 06.2 规划域：里程碑、需求池回池记录、文档草案与版本计划；旧快照没有这个字段。
    #[serde(default)]
    pub plans: PlanStore,
    /// 06.3 变更域：变更记录与外部更新回执；旧快照没有这个字段。
    #[serde(default)]
    pub changes: ChangeStore,
    /// 09.1 质量证据中心：标准目录、冲突裁决、条款签署、438C 导出与 5000B 证据；
    /// 旧快照没有这个字段。
    #[serde(default)]
    pub standards: StandardsStore,
    /// 09.2 制品来源绑定、签名策略与验签、签发者撤销、离线规则库与例外审批；
    /// 旧快照没有这个字段。
    #[serde(default)]
    pub provenance: ProvenanceStore,
    /// 09.3 晋升链路与重核、分级与跨域授权、测评结论、测试结果与评价回写、分保范围
    /// 确认与材料、制度版本与工单钉版重放；旧快照没有这个字段。
    #[serde(default)]
    pub promotions: PromotionStore,
    /// 08.1 设计工作台：候选设计与取舍、4A 视图元素与联动、接口版本与矛盾、
    /// 构建/用例依赖与失效传播、设计评审与接口冻结、外部建模器回执；旧快照没有这个字段。
    #[serde(default)]
    pub designs: DesignStore,
    /// 08.2 共享上下文、差异确认、隔离构建与测试执行；旧快照没有这个字段。
    #[serde(default)]
    pub builds: BuildStore,
    /// 08.3 流水线故障与运维工单转交、发布记录与报告闸门晋升落账；旧快照没有这个字段。
    #[serde(default)]
    pub releases: ReleaseStore,
    /// 10.1 构件市场：版本 / 授权 / 使用 / 验收 / 旧资产补录 / 封装记录；旧快照没有这个字段。
    #[serde(default)]
    pub market: MarketStore,
    /// 10.2 蓝图：草稿 / 撤销栈 / 修订 / 验证戳 / 物化记录与候选推荐提案；旧快照没有这个字段。
    #[serde(default)]
    pub blueprints: BlueprintStore,
    /// 10.3 沙箱预览与发布：预览记录 / 发布记录 / 撤回通知；旧快照没有这个字段。
    #[serde(default)]
    pub previews: PreviewStore,
    /// 11 册嵌入式产线：固件构建/仿真/实板证据与授权试验板；旧快照没有这个字段。
    #[serde(default)]
    pub firmware: FirmwareStore,
    /// 14.2 调度域：节点登记记录（按 node_id）；旧快照没有这个字段。
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeRecord>,
    /// 14.2 调度域：团队资质（按 team）；旧快照没有这个字段。
    #[serde(default)]
    pub teams: BTreeMap<String, TeamProfile>,
    /// 14.2 调度域：任务记录（按 task_id）；旧快照没有这个字段。
    #[serde(default)]
    pub tasks: BTreeMap<String, TaskRecord>,
    /// 14.2 调度域：租约记录（追加式，同任务至多一个 Held）；旧快照没有这个字段。
    #[serde(default)]
    pub leases: Vec<LeaseRecord>,
    /// 14.2 调度域：结项结果（按 task_id，仅当前最大尝试号可写）；旧快照没有这个字段。
    #[serde(default)]
    pub task_results: BTreeMap<String, TaskResult>,
    /// Explicitly approved offline inspections only. Legacy tasks never opt in.
    #[serde(default)]
    pub inspections: BTreeMap<String, InspectionApproval>,
    /// 13.1 交付与运维：环境 / 回退点 / 发布计划 / 发布批次 / 实际回执；旧快照没有这个字段。
    #[serde(default)]
    pub rollouts: RolloutStore,
    /// 13.3 事件聚合 / AI 诊断报告 / 修复版本与知识回流；旧快照没有这个字段。
    #[serde(default)]
    pub incidents: IncidentStore,
    #[serde(default)]
    pub knowledge: crate::knowledge::Ledger,
    #[serde(default)]
    pub operations: operations::OperationsState,
    #[serde(default)]
    pub feedback: feedback::Ledger,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum FactoryWalOp {
    SpaceCreate(Space),
    SpaceArchive { space_id: String },
    /// 设置部门空间的 token 预算池（0 = 取消）
    BudgetSet { space_id: String, token_budget: u64 },
    WorkflowCreate(WorkItem),
    WorkflowUpdateStatus {
        id: String,
        stage: Stage,
        status: WorkItemStatus,
        event: StageEvent,
    },
    WorkflowRecordArtifact {
        id: String,
        stage: Stage,
        artifact: ArtifactRef,
    },
    /// 记录或清除（`exit: None`）当前阶段 Agent 的退出状态
    WorkflowRecordExit {
        id: String,
        exit: Option<AgentExit>,
    },
    AssetRegister(AssetRecord),
    /// 10.1 遗留资产晋升：唯一路径是 `MarketStore::promote_legacy_asset`（须先补录质量/许可证/
    /// 来源 + 报告闸门）。`by` / `at_ms` 对 10.1 之前的旧记录缺省为空 → 重放时被当前校验收拒
    /// （旧的无闸门晋升不得复活）。
    AssetPromote {
        id: String,
        #[serde(default)]
        by: String,
        #[serde(default)]
        at_ms: u64,
    },
    Knowledge(Box<crate::knowledge::Event>),
    KnowledgeDiscarded { dispatch: String, item: crate::knowledge::Discarded },
    KnowledgeSearch { aid: Aid, dispatch: String, record: Box<crate::knowledge::SearchRecord> },
    TicketSubmitted {
        ticket: Ticket, owner: Option<crate::knowledge::Owner>,
        submitter: Option<crate::membership::MembershipRecord>,
        actor: String, at_ms: u64,
    },
    TicketUpdated {
        id: String, event: crate::tickets::TicketEvent,
        delegate: Option<crate::membership::MembershipRecord>,
        workflow: Option<Box<WorkItem>>,
    },
    ScopedTicket { ticket: Ticket, owner: crate::knowledge::Owner },
    TicketOpen(Ticket),
    TicketTriage { id: String, ops_owner: String },
    TicketEscalate { id: String, workflow_id: String },
    TicketResolve { id: String, resolution: String },
    TicketClose { id: String },
    /// 授予 aid 工具槽位（slots 为空表示该 aid 不被授予任何槽位）
    ToolGrant {
        aid: Aid, slots: Vec<String>, workspace: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dispatch_receipt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<Box<crate::knowledge::TaskContext>>,
    },
    /// 撤销 aid 的全部工具授权
    ToolRevoke { aid: Aid },
    /// 05.3 会签台账追加一条岗位会签记录
    CountersignAppend(CountersignRecord),
    MembershipsConfigured,
    MembershipBaseline(Vec<crate::membership::MembershipRecord>),
    /// 05.3 撤销水位推进（只增不减；低版本重放不得回退水位）
    RevocationAdvance {
        organization: String,
        space: String,
        principal: String,
        post: String,
        revoked_through: u64,
    },
    /// 07.1 注册（或更新）版本化流程模板；重放走与注册同一套入库校验，
    /// 被当前校验拒绝的记录不进入状态（悬空边、无上限回环等）。
    TemplateRegister(WorkflowTemplate),
    /// 07.1 创建模板实例（重放走 `TemplateInstance::validate` 同一校验；
    /// 实例 ID 已存在时拒绝）
    TemplateInstanceStart(TemplateInstance),
    /// 07.1 模板实例状态更新（完成/重试/审批/超时巡检后的落盘形态；
    /// 实例不存在或结构不自洽时拒绝）
    TemplateInstanceState(TemplateInstance),
    /// 07.2 业务结果与待发事件同事务提交：实例状态变更与其事件一次 WAL 事务落盘。
    /// apply 重放走同一套校验——事件过幂等（`apply_once`：新键才写入，重放/冲突
    /// 记录拒绝）与因果（前驱已提交）核对，实例过 `TemplateInstance::validate`
    /// 且必须已存在；任一半被拒则整条拒绝，不允许“结果落了、事件丢了”或反之的
    /// 中间态。
    WorkflowEventCommit {
        instance: TemplateInstance,
        event: WorkflowEvent,
    },
    /// 07.3 订阅者游标确认：推进该订阅者的已确认游标（只增不减）并把保留水位
    /// 推进到全部订阅者已确认游标的最小值——seq ≤ 水位的已确认事件从日志裁剪
    /// （快照瘦身），回执索引、事件 ID 索引与工单因果链索引保留（判重与因果
    /// 反查不受裁剪影响）。重放走 `WorkflowEventLog::confirm` 同一校验。
    EventCursorConfirm {
        subscriber: String,
        cursor: u64,
    },
    /// 有受管订阅时管理员确认也须核对原订阅集合，防止漏放慢订阅。
    EventMaintenance { prior: String, subscriber: String, cursor: u64 },
    EventRegister { prior: String, subscriber: String, registration: EventSubscription },
    EventUnregister { prior: String, subscriber: String, generation: String },
    EventPageDelivered { prior: String, subscriber: String, page: DeliveredPage },
    EventPageAck { prior: String, subscriber: String, generation: String, page: PageReceipt },
    /// 06.1 需求集导入（全新版本；重放走 `RequirementStore::import` 同一校验，
    /// 键已存在拒绝——daemon 不写重放/冲突记录）
    RequirementImport(RequirementSetRecord),
    /// 06.1 条目确认（draft → confirmed，记录确认人；重放走
    /// `RequirementStore::confirm_item` 同一校验：条目必须存在且未确认）
    RequirementItemConfirm {
        organization: String,
        set_id: String,
        rev: u64,
        item_id: String,
        by: String,
        at_ms: u64,
    },
    /// 06.1 专家报告提交（全新（专家 × 尝试号）落槽；重放走
    /// `RequirementStore::record_report` 同一校验：需求集存在、尝试号匹配、
    /// `apply_once` 判定为新键——重放/冲突记录拒绝落盘）
    RequirementReportSubmit {
        organization: String,
        set_id: String,
        rev: u64,
        specialist: ReqSpecialist,
        record: ReportRecord,
    },
    /// 06.1 专家报告驳回：仅该专家槽尝试号递增重做，被驳回报告进历史
    /// （重放走 `RequirementStore::reject_report` 同一校验）
    RequirementReportReject {
        organization: String,
        set_id: String,
        rev: u64,
        specialist: ReqSpecialist,
        adjudicator: String,
        reason: String,
        at_ms: u64,
    },
    /// 06.2 人工裁决：治理重复/冲突对的裁定入台账（内嵌双方原文差异；重放走
    /// `RequirementStore::adjudicate` 同一校验：对必须在发现内、未裁决过、未冻结）
    RequirementAdjudicate {
        organization: String,
        set_id: String,
        rev: u64,
        left: String,
        right: String,
        outcome: AdjudicationOutcome,
        adjudicator: String,
        reason: String,
        at_ms: u64,
    },
    /// 06.2 基线冻结：`baseline::freezable` 闸门为真才落基线（重放走
    /// `RequirementStore::freeze_baseline` 同一校验；同一版本只能冻结一次）
    RequirementFreeze {
        organization: String,
        set_id: String,
        rev: u64,
        frozen_by: String,
        at_ms: u64,
    },
    /// 06.2 里程碑排期：已冻结基线条目按容量确定性装包，超量项回需求池
    /// （重放走 `PlanStore::schedule_milestone` 同一校验；里程碑 ID 已存在拒绝）
    MilestoneSchedule {
        milestone_id: String,
        organization: String,
        set_id: String,
        rev: u64,
        iteration: String,
        release: String,
        capacity: u64,
        planner: String,
        at_ms: u64,
    },
    /// 06.2 文档草案生成：服务端从冻结基线确定性重建（重放同校验：基线冻结、
    /// 未签发；草案内容由基线确定，不随 op 携带）
    RequirementDraftGenerate {
        organization: String,
        set_id: String,
        rev: u64,
        at_ms: u64,
    },
    /// 06.2 文档草案签发：缺项阻止（覆盖核对在 `PlanStore::issue_draft`——每段回链
    /// 可核且基线条目全有对应段；重放同校验，已签发拒绝重复签发）
    RequirementDraftIssue {
        organization: String,
        set_id: String,
        rev: u64,
        sections: Vec<DraftSection>,
        by: String,
        at_ms: u64,
    },
    /// 06.2 版本计划生成：里程碑条目按角色两组并行分派（重放走
    /// `PlanStore::build_version_plan` 同一校验；计划 ID 已存在拒绝）
    RequirementVersionPlan {
        plan_id: String,
        organization: String,
        set_id: String,
        rev: u64,
        milestone_id: String,
        role: String,
        group_capacity: [u64; 2],
        planner: String,
        at_ms: u64,
    },
    /// 06.2 派发项状态更新：锁定（重排保留）/故障（记录历史并重排）/阻塞（回计划表），
    /// 重放走 `PlanStore::dispatch_update` 同一校验
    RequirementDispatchUpdate {
        organization: String,
        set_id: String,
        rev: u64,
        plan_id: String,
        item_id: String,
        action: DispatchAction,
        at_ms: u64,
    },
    /// 06.3 变更分析落档：条目 diff + 影响闭包在档（重放走 `ChangeStore` 同一校验：
    /// 由已落地数据确定性重建分析后 `record_analysis`——同键同容幂等、同键异容拒绝；
    /// 分析内容不随 op 携带，重放始终同源）
    RequirementChangeAnalyze {
        organization: String,
        set_id: String,
        next_rev: u64,
        max_depth: usize,
        by: String,
        at_ms: u64,
    },
    /// 06.3 变更确认：上一版冻结基线与已签发草案的批准态显式失效（重放走
    /// `ChangeStore::confirm` 同一校验；确认时新版本若已冻结则一并闭环 `revised`）
    RequirementChangeConfirm {
        organization: String,
        set_id: String,
        next_rev: u64,
        by: String,
        at_ms: u64,
    },
    /// 06.3 外部需求更新投递（重放走 `ChangeStore::deliver_external` 同一校验：
    /// 同键同摘要回放、同键异文冲突拒绝、新修订导入并自动触发变更分析）
    RequirementExternalUpdate {
        organization: String,
        space_id: String,
        set_id: String,
        source_id: String,
        rev: u64,
        source_anchor: String,
        source_text: String,
        items: Vec<ItemPlan>,
        delivered_by: String,
        at_ms: u64,
        max_depth: usize,
    },
    /// 09.1 标准登记（重放走 `StandardsStore::register_standard` 同一校验：键已存在
    /// 拒绝；登记态必须是草稿——受控走显式批准 op）
    StandardsRegister(StandardRecord),
    /// 09.1 标准受控（标准管理员批准生效；重放同校验：已受控拒绝重复批准）
    StandardsControl {
        standard_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 09.1 条款登记（重放同校验：标准存在、条款 ID 全局唯一）
    StandardsClauseRegister(Clause),
    /// 09.1 冲突裁决（重放走 `StandardsStore::adjudicate` 同一校验：对必须在冲突
    /// 检测输出内且未裁决过）
    StandardsAdjudicate {
        left: String,
        right: String,
        outcome: Adjudication,
        adjudicator: String,
        basis: String,
        at_ms: u64,
    },
    /// 09.1 条款签署登记（重放同校验：条款受控、截止晚于签署、完全重复拒绝）
    StandardsClauseSignoff(ClauseSignoff),
    /// 09.1 438C 导出模板登记（重放同校验：模板键已存在拒绝；登记态不得自带授权）
    StandardsTemplateRegister(ExportTemplate),
    /// 09.1 438C 导出模板授权（授权模板才可导出；重放同校验：已授权拒绝）
    StandardsTemplateAuthorize {
        template_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 09.1 438C 受控导出（重放由输入确定性重建——导出内容不随 op 携带，重放始终
    /// 同源；导出 ID 已存在拒绝；`at_ms` 兼作条款签署/豁免有效性的核查基准时刻）
    #[allow(clippy::too_many_arguments)]
    Gjb438cExportCreate {
        export_id: String,
        template_id: String,
        template_version: String,
        organization: String,
        space_id: String,
        object_type: String,
        artifact_digest: String,
        input: SrsInput,
        references: Vec<String>,
        by: String,
        at_ms: u64,
    },
    /// 09.1 5000B 证据记录登记（重放走 `StandardsStore::register_evidence` 同一校验：
    /// 记录 ID 唯一；登记时已过期拒绝 `expired`）
    EvidenceRegister(EvidenceRecord),
    /// 09.2 工具身份登记（2.08 工具身份是数据；重放走 `ProvenanceStore::register_tool`
    /// 同一校验：键已存在拒绝）
    ProvenanceToolRegister(ToolIdentity),
    /// 09.2 签名策略登记（草稿态；重放走 `ProvenanceStore::register_policy` 同一校验：
    /// 键已存在拒绝、登记态必须是草稿——受控走显式批准 op）
    ProvenancePolicyRegister(SignaturePolicyRecord),
    /// 09.2 签名策略受控（主管方确认生效；重放同校验：已受控拒绝重复批准）
    ProvenancePolicyControl {
        policy_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 09.2 制品来源绑定登记（重放走 `ProvenanceStore::register_binding` 同一校验：
    /// 七项齐全、工具身份须已登记、同一（组织/空间/摘要）只绑一次；变更记录由登记
    /// 确定性推导，不随 op 携带）
    ProvenanceBindingRegister(ProvenanceBinding),
    /// 09.2 制品验签（重放重跑同一验签：受控策略 + 受控信任根 + 已知算法 + 签发者在
    /// 策略内且未撤销 + ring Ed25519；验签 ID 唯一）
    ProvenanceSignatureVerify {
        verification_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        policy_id: String,
        policy_version: String,
        submission: SignatureSubmission,
        by: String,
        at_ms: u64,
    },
    /// 09.2 签发者撤销/恢复（重放走 `ProvenanceStore::record_signer_revocation` 同一校验：
    /// 历史保留、同态重复操作拒绝）
    ProvenanceSignerRevocation(SignerRevocationRecord),
    /// 09.2 离线规则库登记（带有效期；重放同校验：键唯一、登记时已过期拒绝 `expired`）
    ProvenanceRulePackSet(RulePack),
    /// 09.2 例外审批登记（带期限；重放同校验：例外 ID 唯一、登记时已过期拒绝）
    ProvenanceExceptionRegister(ProvenanceException),
    /// 09.3 制品入库登记（开发库；重放走 `PromotionStore::register_stage` 同一校验：
    /// 键已存在拒绝）
    PromotionStageRegister(StageEntry),
    /// 09.3 逐级晋升（重放走 `PromotionStore::promote` 同一校验：制品必须在当前阶段、
    /// 不得越级/回退/重复、产品库须有达标评价；五项重核在 `at_ms` 时刻重算——判定输入
    /// 随 op 落盘，重放始终同源）
    PromotionCreate(PromotionRequest),
    /// 09.3 分级标记（重放同校验：与当前标记完全相同拒绝，变更时旧标记进历史）
    ClassificationMarkSet(ClassificationMark),
    /// 09.3 跨域授权登记（重放同校验：授权 ID 唯一、登记时已过期拒绝 `expired`）
    CrossDomainApprovalRegister(CrossDomainApproval),
    /// 09.3 主管方测评结论登记（重放同校验：记录 ID 唯一、登记时已过期拒绝）
    AssessmentRegister(AssessmentRecord),
    /// 09.3 测试结果记录登记（重放同校验：记录 ID 唯一、测试项非空且 ID 唯一）
    TestResultRegister(TestResultRecord),
    /// 09.3 发布前质量门禁（达标从测试结果记录推导、进程退出码不作判据；重放由已落地
    /// 数据确定性重建并回写同一条评价——评价内容不随 op 携带）
    ReleaseQualityGate {
        evaluation_id: String,
        organization: String,
        space_id: String,
        artifact_digest: String,
        subject: String,
        by: String,
        at_ms: u64,
    },
    /// 09.3 分保适用制度与范围确认（重放同校验：所列制度版本须存在、受控且适用该范围）
    AssuranceScopeConfirm(AssuranceScopeConfirmation),
    /// 09.3 分保材料登记（重放同校验：材料 ID 唯一、审计与测评材料引用非空）
    AssuranceMaterialsRegister(AssuranceMaterials),
    /// 09.3 制度版本登记（草稿态；重放同校验：键已存在拒绝、登记态必须是草稿）
    PolicyVersionRegister(PolicyVersionRecord),
    /// 09.3 制度版本受控（重放同校验：已受控拒绝重复批准）
    PolicyVersionControl {
        policy_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 09.3 工单钉版（重放由已落地数据确定性重建：钉该制度当时最新受控版本）
    WorkOrderPin {
        work_order_id: String,
        organization: String,
        space_id: String,
        policy_id: String,
        by: String,
        at_ms: u64,
    },
    /// 09.3 重放授权登记（重放同校验：须指向该工单钉死的版本、登记时已过期拒绝）
    ReplayAuthorizationRegister(ReplayAuthorization),
    /// 09.3 授权重放（重放同校验：未授权/授权过期拒绝 `replay-denied`；执行钉死的原版）
    PolicyReplay {
        replay_id: String,
        work_order_id: String,
        by: String,
        at_ms: u64,
    },
    /// 09.3 审批对象 → 制品摘要绑定（重放同校验：绑定键唯一）
    ApprovalObjectBind(ApprovalBinding),
    /// 09.3 带制品摘要的审批（重放走 `PromotionStore::approve` 同一校验：审批时刻重核在
    /// `at_ms` 重算——判定输入随 op 落盘，重放始终同源）
    QualityApprove(ApprovalRequest),
    /// 08.1 候选设计登记（重放走 `DesignStore::register_candidate` 同一校验：需求引用
    /// 逐条在同空间存在、候选 ID 唯一）
    DesignCandidateRegister(DesignCandidate),
    /// 08.1 候选设计实质修改（重放同校验：版本 +1、旧版本进历史、绑定旧版本的评审失效）
    DesignCandidateRevise {
        organization: String,
        candidate_id: String,
        content: CandidateContent,
        by: String,
        at_ms: u64,
    },
    /// 08.1 候选采纳/否决（显式终态动作；重放同校验：已决定拒绝重复决定）
    DesignCandidateDecide {
        organization: String,
        candidate_id: String,
        adopt: bool,
        reason: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 4A 视图元素登记（重放走 `DesignStore::register_element` 同一校验：元素 ID 唯一）
    DesignElementRegister(ViewElement),
    /// 08.1 元素版本变更（重放同校验：版本 +1、旧版本留存、联动元素标记需复核）
    DesignElementRevise {
        organization: String,
        element_id: String,
        element_type: String,
        anchor: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 联动元素复核（重放同校验：清除待复核标记并留痕；无待复核标记拒绝）
    DesignElementRecheck {
        organization: String,
        element_id: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 跨视图联动链接登记（重放同校验：非自环、同空间、不重复）
    DesignLinkRegister(ElementLink),
    /// 08.1 接口草稿版本登记（重放走 `DesignStore::register_interface` 同一校验：所属候选
    /// 与端点元素同空间、键唯一、登记态草稿）
    DesignInterfaceRegister(InterfaceRecord),
    /// 08.1 接口草稿版本原地修改（重放同校验：受控版本与冻结后拒绝、与当前内容相同拒绝）
    DesignInterfaceRevise {
        organization: String,
        candidate_id: String,
        interface_id: String,
        version: String,
        direction: InterfaceDirection,
        protocol: String,
        endpoint_element_id: String,
        contract_digest: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 接口版本登记为受控（版本变更事件；重放同校验：已受控拒绝；绑定/依赖旧版本的
    /// 评审、构建、用例与冻结的失效结论由状态确定性推导，不随 op 携带）
    DesignInterfaceControl {
        organization: String,
        candidate_id: String,
        interface_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 UI 原型登记（重放同校验：关联接口版本须本空间受控、原型版本键唯一）
    DesignPrototypeRegister(UiPrototype),
    /// 08.1 候选绑定（重放走 `DesignStore::bind` 同一校验：绑定 ID 唯一、冻结后不可增删、
    /// 同一目标不重复、对方版本由状态确定性解析——不随 op 携带）
    DesignBindingRegister {
        organization: String,
        candidate_id: String,
        binding_id: String,
        target: BindingTarget,
        by: String,
        at_ms: u64,
    },
    /// 08.1 候选绑定撤回（显式留痕；重放同校验：已撤回拒绝重复撤回、冻结后拒绝）
    DesignBindingWithdraw {
        organization: String,
        candidate_id: String,
        binding_id: String,
        reason: String,
        by: String,
        at_ms: u64,
    },
    /// 08.1 构建/用例依赖登记（依赖的接口 ID+版本须为现行受控版本；重放同校验：ID 唯一）
    DesignDependencyRegister(DependentRecord),
    /// 08.1 失效依赖重建（重放同校验：仅失效对象可重建、新一代接口须现行受控；旧代与
    /// 失效原因进历史）
    DesignDependencyRebuild {
        organization: String,
        kind: DependentKind,
        dependency_id: String,
        interfaces: Vec<InterfaceRef>,
        by: String,
        at_ms: u64,
    },
    /// 08.1 设计评审登记（重放走 `DesignStore::submit_review` 同一校验：设计版本+接口版本
    /// 集合的组合摘要确定性重建、矛盾与落后绑定阻断通过、作者独立性、登记期声明的外部
    /// 回执闸门在 `at_ms` 按 09.2 工具登记重算）
    DesignReviewSubmit {
        organization: String,
        candidate_id: String,
        review_id: String,
        conclusion: ReviewConclusion,
        comment: String,
        export_digest: Option<String>,
        reviewer: String,
        at_ms: u64,
    },
    /// 08.1 接口冻结（重放走 `DesignStore::freeze_interfaces` 同一校验：有效评审报告、
    /// 可测试原型绑定、无未解决矛盾/落后绑定、作者独立性、登记期声明的外部回执闸门
    /// 在 `at_ms` 按 09.2 工具登记重算）
    DesignInterfaceFreeze {
        organization: String,
        candidate_id: String,
        export_digest: Option<String>,
        by: String,
        at_ms: u64,
    },
    /// 08.1 外部建模器回执登记（重放走 `DesignStore::register_receipt` 同一校验：工具
    /// 身份须已在 09.2 工具登记中登记、登记人独立于候选作者、回执 ID 唯一、登记时已
    /// 过期拒绝）
    DesignModelerReceiptRegister(ModelerReceipt),
    /// 08.2 共享上下文登记（重放走 `BuildStore::register_context` 同一校验：关联工单/
    /// 需求条目须在同空间存在、派发记录非空、上下文 ID 唯一）
    BuildContextRegister(BuildContext),
    /// 08.2 上下文派发记录（重放走 `BuildStore::dispatch_context`）
    BuildContextDispatch {
        organization: String,
        context_id: String,
        source: ContextSource,
        by: String,
        at_ms: u64,
    },
    /// 08.2 上下文版本推进（重放走 `BuildStore::advance_context`：携带版本须为当前版本、
    /// 源提交须有实质变化；旧差异/确认/构建随之失效）
    BuildContextAdvance {
        organization: String,
        context_id: String,
        context_version: u64,
        source_commit: String,
        commit_digest: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 上下文暂停/恢复/回退（重放走 `BuildStore::apply_context_state`）
    BuildContextState {
        organization: String,
        context_id: String,
        action: StateAction,
        by: String,
        at_ms: u64,
    },
    /// 08.2 变更登记（重放走 `BuildStore::register_change`：需求引用同空间存在、候选引用
    /// 同空间存在、上下文版本须为当前版本）
    BuildChangeRegister(CodeChange),
    /// 08.2 变更修订（重放走 `BuildStore::revise_change`：新提议提交、上下文版本须为当前
    /// 版本；旧差异/确认/构建失效）
    BuildChangeRevise {
        organization: String,
        change_id: String,
        context_version: u64,
        proposed_commit: String,
        commit_digest: String,
        patch_digest: String,
        patch: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 变更暂停/恢复/回退（重放走 `BuildStore::apply_change_state`）
    BuildChangeState {
        organization: String,
        change_id: String,
        action: StateAction,
        by: String,
        at_ms: u64,
    },
    /// 08.2 差异登记（重放走 `BuildStore::register_diff`：钉住当前变更版本与上下文版本；
    /// 同版本旧差异被取代）
    BuildDiffRegister {
        organization: String,
        diff_id: String,
        change_id: String,
        context_version: u64,
        files: Vec<String>,
        summary: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 人工确认（重放走 `BuildStore::confirm_diff`：确认人 ≠ 变更作者、确认只对这一份
    /// 差异有效、拒绝须带原因）
    BuildConfirmationSubmit {
        organization: String,
        confirmation_id: String,
        change_id: String,
        diff_id: String,
        context_version: u64,
        accept: bool,
        reason: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 合入（重放走 `BuildStore::record_merge`：仅有效接受确认与现行通过构建之后）
    BuildMergeRecord {
        organization: String,
        merge_id: String,
        change_id: String,
        confirmation_id: String,
        context_version: u64,
        commit_id: String,
        commit_digest: String,
        artifact_digest: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 项目登记（重放走 `BuildStore::register_project`）
    BuildProjectRegister(ProjectRecord),
    /// 08.2 隔离构建创建（重放走 `BuildStore::create_build` 与 08.1 `register_dependent`：
    /// 无有效确认不得建构建、接口须现行受控）
    BuildIsolatedCreate(IsolatedBuildInput),
    /// 08.2 隔离构建执行（重放走 `BuildStore::execute_build`）
    BuildExecute {
        organization: String,
        build_id: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 构建通过/未通过闸门（重放走 `BuildStore::pass_build` / `fail_build`：四类报告
    /// 齐备、08.1 依赖有效、性能回归阈值）
    BuildGate {
        organization: String,
        build_id: String,
        passed: bool,
        reason: String,
        by: String,
        at_ms: u64,
    },
    /// 08.2 低码预览登记（重放走 `BuildStore::register_preview`：须引用已成功构建）
    BuildPreviewRegister(LowCodePreview),
    /// 08.2 测试运行与报告登记（重放走 `BuildStore::record_run`：报告不可覆盖、报告与
    /// 构建绑定、失败用例须带原因）
    BuildRunRecord(RunInput),
    /// 08.2 性能基线登记（重放走 `BuildStore::register_baseline`：须指向同一项目先前通过
    /// 的性能运行、同一（项目, 指标）只登记一次）
    BuildPerfBaselineRegister {
        organization: String,
        baseline_id: String,
        project_id: String,
        run_id: String,
        metric: String,
        direction: RegressionDirection,
        max_regression_bps: u32,
        by: String,
        at_ms: u64,
    },
    /// 08.2 用例登记（重放走 `BuildStore::register_case` 与 08.1 `register_dependent`）：
    /// 需求条目/验收条目须同空间存在）
    BuildCaseRegister(CaseInput),
    /// 08.2 用例复核（重放走 `BuildStore::recheck_case`：改绑现行需求修订）
    BuildCaseRecheck {
        organization: String,
        case_id: String,
        by: String,
        at_ms: u64,
    },
    /// 08.3 报告闸门晋升（重放走 `release::promote_with_report_gate`：报告前置闸门 +
    /// 产品库独立 QA 签署闸门 + 09.3 `PromotionStore::promote`）
    PromotionReportGatedCreate(PromotionRequest),
    /// 08.3 发布记录登记（重放走 `ReleaseStore::register_release`：制品须经报告闸门晋升
    /// 到产品库）
    ReleaseRegister(ReleaseRecord),
    /// 新登记将决策时刻的在岗 QA 随同发布请求落盘，重放不查询宿主成员源。
    ReleaseRegisterChecked { record: ReleaseRecord, qa: Vec<(String,String)> },
    /// 08.3 流水线故障登记（重放走 `ReleaseStore::register_failure`：构建与运行须存在且
    /// 归属一致）
    PipelineFailureRegister(PipelineFailure),
    /// 08.3 流水线故障转交运维工单（重放走 `ReleaseStore::hand_off_failure`：复用同一
    /// `TicketStore::open`，同一故障只转交一次）
    PipelineFailureTicketHandoff {
        failure_id: String,
        ticket_id: String,
        by: String,
        at_ms: u64,
    },
    /// 10.1 构件市场：版本登记（重放走 `MarketStore::register_version` 同一校验）
    MarketVersionRegister(ComponentVersion),
    /// 10.1 构件市场：市场版本补录（重放走 `MarketStore::supplement_version`：质量证据须真实）
    MarketVersionSupplement {
        component_id: String,
        version: String,
        license: LicenseRef,
        source: SourceRef,
        quality: QualityRef,
        by: String,
        at_ms: u64,
    },
    /// 10.1 构件市场：旧资产补录（重放走 `MarketStore::supplement_legacy`：质量证据须真实）
    MarketLegacySupplement(LegacySupplement),
    /// 10.1 构件市场：组装式复用的使用记录落账（重放走 `MarketStore::append_usages_in_spaces`：
    /// 按使用 ID 幂等、不重跑闸门——重放不得因事后撤回 / 过期而失败）
    MarketAssemblyConsume {
        usages: Vec<UsageRecord>,
    },
    /// 10.1 构件市场：一键封装（重放走 `MarketStore::encapsulate`）
    MarketEncapsulate(EncapsulationInput),
    /// 10.1 构件市场：授权登记（重放走 `MarketStore::register_grant`）
    MarketGrantRegister(GrantRecord),
    /// 10.1 构件市场：消费锁定（重放走 `MarketStore::consume`：只受控未撤回、摘要一致、授权有效）
    MarketConsume(ConsumptionInput),
    /// 10.1 构件市场：验收登记（重放走 `MarketStore::register_acceptance`）
    MarketAcceptanceRegister(AcceptanceRecord),
    /// 10.1 构件市场：版本晋升（重放走 `MarketStore::promote_version`：补录三要件 +
    /// `release::report_gate`）
    MarketVersionPromote {
        component_id: String,
        version: String,
        by: String,
        at_ms: u64,
    },
    /// 10.1 构件市场：版本撤回（重放走 `MarketStore::revoke_version`）
    MarketVersionRevoke {
        component_id: String,
        version: String,
        reason: String,
        by: String,
        at_ms: u64,
        /// 10.3：与撤回同一条 WAL 事务落账的撤回通知；旧行没有该字段，重放时通知为空。
        #[serde(default)]
        notices: Vec<RevocationNotice>,
    },
    /// 10.2 蓝图：单一变体，内层枚举镜像 store 方法；重放走
    /// `BlueprintStore::apply_op`（与写路径同一实现）。
    BlueprintApply {
        blueprint_id: String,
        op: BlueprintWalOp,
        by: String,
        at_ms: u64,
    },
    /// 10.3 沙箱预览与发布：单一变体，内层枚举镜像 store 方法；重放走
    /// `PreviewStore::apply_op`（与写路径同一实现）。
    PreviewApply {
        op: PreviewWalOp,
    },
    /// 11 册嵌入式产线：固件证据登记，单一变体镜像 store 方法；重放走
    /// `FirmwareStore::apply_op`（与写路径同一实现）。
    FirmwareApply {
        op: FirmwareWalOp,
    },
    /// 14.2 调度域：节点注册（同 node_id 重注册整体替换，token_sha256 更新）
    NodeRegister { node: NodeRecord },
    /// 14.2 调度域：节点状态转换（Active/Suspended/Revoked）
    NodeState { node_id: String, state: NodeState },
    /// 14.2 调度域：团队资质设置（同 team 覆盖）
    TeamProfileSet { profile: TeamProfile },
    /// 14.2 调度域：任务提交（同 task_id 已存在则幂等跳过，不覆盖进度）
    TaskSubmit { task: TaskRecord },
    InspectionSubmit {
        task: TaskRecord,
        root_digest: String,
        #[serde(default)]
        origin: Option<InspectionOrigin>,
    },
    /// 14.2 调度域：落租约（同任务旧 Held 先置 Released，同 task+attempt 重放幂等跳过）
    TaskLease { lease: LeaseRecord },
    /// 14.2 调度域：结果提交（仅当前最大尝试号且 Held 租约生效，记录结果摘要；
    /// 旧尝试号/已提交租约幂等拒绝，不得覆盖新结果）
    TaskSettled {
        task_id: String,
        attempt: u64,
        node_id: String,
        digest: String,
        summary: String,
        at_ms: u64,
    },
    /// 14.2 调度域：任务取消（Queued/Dispatched → Cancelled，Held 租约置 Released；
    /// 已完成/已取消任务幂等跳过）
    TaskCancelled { task_id: String, reason: String },
    /// 14.2 调度域：租约到期/撤销回收（匹配 `(task_id, attempt)` 的 `Held` → `Expired`，
    /// 任务回到 `Queued` 待以递增尝试号重分配；不匹配/已终结的记录幂等忽略）
    LeaseExpired { task_id: String, attempt: u64 },
    /// 13.1 交付与运维：设置发布环境（同 env_id 整体替换；重放走
    /// `RolloutStore::set_environment` 同一校验）
    RolloutEnvironmentSet { env: EnvironmentRecord },
    /// 13.1 交付与运维：设置回退点（同 point_id 整体替换；已验证须有验真者与验真时间；
    /// 重放走 `RolloutStore::set_rollback_point` 同一校验）
    RolloutRollbackPointSet { point: RollbackPoint },
    /// 13.1 交付与运维：提交发布计划（相同内容重放幂等；store 重算写入审批摘要；
    /// 重放走 `RolloutStore::submit_plan` 同一校验）
    RolloutPlanSubmit { plan: PlanRecord },
    /// 13.1 交付与运维：批准发布计划（自批拒绝；有效期晚于批准时间；重放走
    /// `RolloutStore::approve_plan` 同一校验：仅 Draft 可批准）
    RolloutPlanApprove {
        plan_id: String,
        approver: String,
        approved_at_ms: u64,
        valid_until_ms: u64,
    },
    /// 原子写入新批次与首次激活；执行时间由 daemon 绑定，恢复时按当时的审批校验。
    RolloutBatchStart { batch: BatchRecord, executor: String, at_ms: u64 },
    RolloutBatchActivate { batch_id: String, executor: String, at_ms: u64 },
    /// 回执及其裁定共用一个持久化边界。
    RolloutReceiptAssess { receipt: RolloutReceipt, at_ms: u64 },
    /// 13.1 交付与运维：创建发布批次（相同内容重放幂等；重放走
    /// `RolloutStore::create_batch` 同一校验：计划 Approved/Executing、目标为计划子集）
    RolloutBatchCreate { batch: BatchRecord },
    /// 旧版批次状态记录兼容重放。新请求只用该操作暂停或冻结。
    RolloutBatchState {
        batch_id: String,
        state: BatchState,
        reason: Option<String>,
    },
    /// 13.1 交付与运维：记录实际设备回执（离线不得成功；完全相同回执幂等忽略；
    /// 重放走 `RolloutStore::record_receipt` 同一校验）
    RolloutReceiptRecord { receipt: RolloutReceipt },
    /// 13.1 交付与运维：授权回退（需已验证回退点且环境相符；已 RolledBack 的同计划/
    /// 批次幂等忽略；重放走 `RolloutStore::apply_rollback` 同一校验）
    RolloutRollback {
        plan_id: String,
        batch_id: String,
        authorized_by: String,
        at_ms: u64,
    },
    /// 13.3 交付与运维：事件聚合开启/上报（关联工单须已存在；同 incident_id 幂等忽略；
    /// 重放走 `IncidentStore::open_incident` 同一校验）
    IncidentOpen { incident: IncidentEvent },
    /// 13.3 交付与运维：追加告警/日志/调用链/版本差异/手册引用（同 evidence_id 同内容幂等、
    /// 异内容拒绝；重放走 `IncidentStore::add_evidence` 同一校验）
    IncidentEvidenceAdd { incident_id: String, evidence: IncidentEvidence },
    /// 13.3 交付与运维：AI 诊断报告（证据/候选原因与置信度/复盘分列；同 report_id 幂等忽略；
    /// 重放走 `IncidentStore::record_report` 同一校验）
    IncidentReportRecord { report: IncidentReport },
    /// 13.3 交付与运维：恢复尝试记录（尝试号连续、同尝试号同结果幂等；恢复失败转研发由调用方
    /// 据结果编排；重放走 `IncidentStore::record_recovery` 同一校验）
    IncidentRecoveryRecord { incident_id: String, attempt: u32, succeeded: bool },
    /// 13.3 交付与运维：修复版本登记（提交人绑定调用方；初始未复核；同 fix_id 幂等忽略；
    /// 重放走 `IncidentStore::register_fix` 同一校验）
    IncidentFixRegister { fix: FixRecord },
    /// 13.3 交付与运维：修复版本用户复核（提交者不可自审、已复核同结论幂等；重放走
    /// `IncidentStore::review_fix` 同一校验）
    IncidentFixReview { fix_id: String, reviewer: String, accepted: bool, at_ms: u64 },
    /// 13.3 交付与运维：修复版本经用户复核后入知识库（同 entry_id 幂等、同 fix 仅一条；
    /// 重放走 `IncidentStore::publish_knowledge` 同一校验）
    IncidentKnowledgePublish { entry: KnowledgeEntry },
    /// 13.3 交付与运维：事件时间线打点（顺序单调、同末项幂等；重放走
    /// `IncidentStore::record_timeline` 同一校验）
    IncidentTimelineRecord { incident_id: String, entry: TimelineEntry },
    Feedback { input: feedback::Feedback, actor: String, at_ms: u64 },
    OperationsAuditGap,
    DelayResolve { input: operations::Resolve, actor: String, at_ms: u64 },
    ObservationRecord { input: operations::ObservationInput, actor: String, at_ms: u64 },
}

pub mod feedback;
pub mod operations;

mod product;
pub(crate) use product::LegacyReplay;

impl FactoryStateSnapshot {
    // 只在磁盘恢复时导入旧格式事实。实时请求和预检仍走 apply 的严格校验。
    fn recover_rollout(
        &mut self,
        op: &FactoryWalOp,
        legacy_dirty: &mut bool,
    ) -> Option<Result<(), String>> {
        use FactoryWalOp::*;
        // 升级后追加的新操作是基于已修复的旧数据生成的。第二次重启也要先复核旧段。
        match op {
            RolloutBatchCreate { .. }
            | RolloutReceiptRecord { .. }
            | RolloutBatchState {
                state: BatchState::Active | BatchState::Completed | BatchState::RolledBack,
                ..
            } => *legacy_dirty = true,
            RolloutBatchStart { .. }
            | RolloutBatchActivate { .. }
            | RolloutReceiptAssess { .. }
                if *legacy_dirty =>
            {
                self.rollouts.reconcile();
                *legacy_dirty = false;
            }
            _ => (),
        }
        Some(match op {
            RolloutBatchCreate { batch } => self.rollouts.import_batch(batch),
            RolloutReceiptRecord { receipt } => self.rollouts.import_receipt(receipt),
            RolloutBatchState {
                batch_id,
                state,
                reason,
            } => self
                .rollouts
                .import_batch_state(batch_id, *state, reason.clone()),
            // 旧提交对重复 ID 采用首次写入胜出，不得用旧重复请求覆盖批准内容。
            RolloutPlanSubmit { plan } if self.rollouts.plans.contains_key(&plan.plan_id) => Ok(()),
            RolloutEnvironmentSet { .. }
            | RolloutRollbackPointSet { .. }
            | RolloutPlanSubmit { .. }
            | RolloutPlanApprove { .. }
            | RolloutRollback { .. }
            | RolloutBatchStart { .. }
            | RolloutBatchActivate { .. } => self.apply(op),
            RolloutReceiptAssess { receipt, at_ms } => self.rollouts.restore_assessment(receipt, *at_ms),
            _ => return None,
        })
    }
}

/// Absence of this witness on an old approval is not proof of a local deployment.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum InspectionOrigin {
    Local,
    Organization(String),
}

/// A node id can be reused. Bind readback to the registration active at settlement.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InspectionApproval {
    #[serde(default)]
    pub origin: Option<InspectionOrigin>,
    pub root_digest: String,
    pub receipt_owner: Option<String>,
}

/// 仅本模块的恢复路径可构造，不是可由客户端输入的操作。
#[derive(Clone, Copy)]
pub(crate) struct LegacyRequirement(());

impl FactoryWalOp {
    fn is_impact_operation(&self) -> bool {
        matches!(self, Self::RequirementChangeAnalyze { .. } | Self::RequirementExternalUpdate { .. })
    }

    fn versioned_requirement(&self) -> bool {
        self.is_baseline_operation() || self.is_impact_operation()
    }

    fn is_baseline_operation(&self) -> bool {
        matches!(self, Self::RequirementFreeze { .. } | Self::MilestoneSchedule { .. }
            | Self::RequirementDraftGenerate { .. } | Self::RequirementDraftIssue { .. }
            | Self::RequirementVersionPlan { .. } | Self::RequirementDispatchUpdate { .. }
            | Self::RequirementChangeConfirm { .. })
    }
}

impl FactoryStateSnapshot {
    /// 即使恢复旧日志，也要校验报告、未决冲突、基线只读、文档回链及计划结构。
    fn apply_baseline(&mut self, op: &FactoryWalOp, history: Option<LegacyRequirement>) -> Result<(), String> {
        let input = crate::planning::PlanInput { requirements: &self.requirements, history };
        match op {
            FactoryWalOp::RequirementFreeze { organization, set_id, rev, frozen_by, at_ms } => {
                self.requirements
                    .record_freeze(organization, set_id, *rev, frozen_by, *at_ms, history)?;
                // 06.3 重新签署闭环：该版本的变更已确认时，冻结即闭环 revised
                self.changes
                    .record_revised(&self.requirements, organization, set_id, *rev, frozen_by, *at_ms, history)?;
            }
            FactoryWalOp::MilestoneSchedule {
                milestone_id,
                organization,
                set_id,
                rev,
                iteration,
                release,
                capacity,
                planner,
                at_ms,
            } => {
                self.plans.schedule_milestone(
                    input,
                    organization,
                    set_id,
                    *rev,
                    milestone_id,
                    iteration,
                    release,
                    *capacity,
                    planner,
                    *at_ms,
                )?;
            }
            FactoryWalOp::RequirementDraftGenerate { organization, set_id, rev, at_ms } => {
                self.plans.generate_draft(input, organization, set_id, *rev, *at_ms)?;
            }
            FactoryWalOp::RequirementDraftIssue { organization, set_id, rev, sections, by, at_ms } => {
                self.plans
                    .issue_draft(input, organization, set_id, *rev, sections, by, *at_ms)?;
            }
            FactoryWalOp::RequirementVersionPlan {
                plan_id,
                organization,
                set_id,
                rev,
                milestone_id,
                role,
                group_capacity,
                planner,
                at_ms,
            } => {
                self.plans.build_version_plan(
                    input,
                    organization,
                    set_id,
                    *rev,
                    milestone_id,
                    plan_id,
                    role,
                    *group_capacity,
                    planner,
                    *at_ms,
                )?;
            }
            FactoryWalOp::RequirementDispatchUpdate {
                organization,
                set_id,
                rev,
                plan_id,
                item_id,
                action,
                at_ms,
            } => {
                self.plans
                    .dispatch_update(input, organization, set_id, *rev, plan_id, item_id, action.clone(), *at_ms)?;
            }
            FactoryWalOp::RequirementChangeConfirm {
                organization,
                set_id,
                next_rev,
                by,
                at_ms,
            } => {
                // confirm 会撤销前版批准。先验新版资格，避免被拒行在恢复时留下半次失效。
                if history.is_none() {
                    crate::change::ChangeStore::check_revision_approval(&self.requirements, organization, set_id, *next_rev)?;
                }
                self.changes.confirm(
                    &mut self.requirements,
                    &mut self.plans,
                    organization,
                    set_id,
                    *next_rev,
                    by,
                    *at_ms,
                )?;
                // 确认时新版本若已冻结（先冻结后确认的次序），确认即闭环 revised
                self.changes
                    .record_revised(&self.requirements, organization, set_id, *next_rev, by, *at_ms, history)?;
            }
            _ => return Err("非基线操作".into()),
        }
        Ok(())
    }

    // 旧版裸行只计算规划图。切勿在重放时引入当年未参与判定的测试和发布，
    // 否则相同分析会因为是否已压缩而得到不同的遗漏结论。
    fn impact_links(&self, organization: &str, set_id: &str, rev: u64, history: Option<LegacyRequirement>)
        -> Result<Option<crate::ontology::OntologyGraph>, String> {
        if history.is_some() {
            return Ok(None);
        }
        crate::change::impact::graph(self, organization, set_id, rev).map(Some)
    }

    fn apply_impact(&mut self, op: &FactoryWalOp, history: Option<LegacyRequirement>) -> Result<(), String> {
        match op {
            FactoryWalOp::RequirementChangeAnalyze {
                organization,
                set_id,
                next_rev,
                max_depth,
                by,
                at_ms,
            } => {
                let extra = self.impact_links(organization, set_id, *next_rev, history)?;
                let record = self.changes.compute_analysis(
                    &self.requirements,
                    &self.plans,
                    organization,
                    set_id,
                    *next_rev,
                    extra.as_ref(),
                    *max_depth,
                    by,
                    *at_ms,
                )?;
                self.changes.record_analysis(record)?;
            }
            FactoryWalOp::RequirementExternalUpdate { .. } => {
                self.apply_external_with_history(op, history)?;
            }
            _ => return Err("非变更分析操作".into()),
        }
        Ok(())
    }

    /// 写路径只发布通过 WAL 预演的状态，重启按完全相同的持久关系重建。
    pub fn apply_external_update(&mut self, op: &FactoryWalOp) -> Result<crate::change::ExternalDelivery, String> {
        self.apply_external_with_history(op, None)
    }

    fn apply_external_with_history(&mut self, op: &FactoryWalOp, history: Option<LegacyRequirement>)
        -> Result<crate::change::ExternalDelivery, String> {
        let FactoryWalOp::RequirementExternalUpdate {
            organization,
            space_id,
            set_id,
            source_id,
            rev,
            source_anchor,
            source_text,
            items,
            delivered_by,
            at_ms,
            max_depth,
        } = op else { return Err("不是外部需求更新操作".into()) };
        let extra = self.impact_links(organization, set_id, *rev, history)?;
        self.changes.deliver_external_with_graph(
            &mut self.requirements,
            &self.plans,
            organization,
            space_id,
            set_id,
            source_id,
            *rev,
            source_anchor,
            source_text,
            items,
            delivered_by,
            *at_ms,
            *max_depth,
            extra.as_ref(),
        )
    }

    /// 重放一条 WAL 记录。被当前校验拒绝的记录返回 `Err`（记录本身不进入状态），
    /// 由调用方决定记日志还是中止；哪些记录被接受、哪些被丢弃由各 store 的校验决定。
    pub fn apply(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        self.check_current_qa(op)?;
        self.apply_recorded(op)
    }

    // 新操作先核名单，已提交的 ProductV2 重放使用决策当时已落盘的名单。
    fn apply_recorded(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        if let Some(prior) = op.retention_prior() {
            if self.events.retention_checkpoint() != prior {
                return Err("订阅变更的前置状态不匹配".into());
            }
        }
        match op {
            FactoryWalOp::Feedback { input, actor, at_ms } => {
                self.apply_feedback(input, actor, *at_ms)?;
            }
            FactoryWalOp::OperationsAuditGap => self.operations.audit_gap = true,
            FactoryWalOp::DelayResolve { input, actor, at_ms } => {
                self.resolve_delay(input, actor, *at_ms)?;
            }
            FactoryWalOp::ObservationRecord { input, actor, at_ms } => {
                self.record_observation(input, actor, *at_ms).map_err(|e| format!("观测拒绝 {e:?}"))?;
            }
            FactoryWalOp::SpaceCreate(s) => {
                self.spaces.create(s.clone())?;
            }
            FactoryWalOp::SpaceArchive { space_id } => {
                // 归档前记下所属部门：账本里该空间的历史消耗仍计入部门预算池
                if let Ok(dept) = self.spaces.department_of(space_id) {
                    self.budgets.archive(space_id, &dept);
                }
                self.tickets.retire_space(space_id);
                self.spaces.spaces.remove(space_id);
            }
            FactoryWalOp::BudgetSet { space_id, token_budget } => {
                match self.spaces.get(space_id) {
                    None => return Err(format!("预算池记录的空间不存在: {space_id}")),
                    Some(sp) if sp.kind != SpaceKind::Department => {
                        return Err(format!("预算池只能设在部门空间上: {space_id}"));
                    }
                    Some(_) => self.budgets.set(space_id, *token_budget),
                }
            }
            FactoryWalOp::WorkflowCreate(w) => {
                self.workflows.create(w.clone())?;
            }
            FactoryWalOp::WorkflowUpdateStatus { id, stage, status, event } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    if w.current_stage != *stage {
                        w.last_exit = None;
                    }
                    w.current_stage = *stage;
                    w.status = status.clone();
                    w.history.push(event.clone());
                }
            }
            FactoryWalOp::WorkflowRecordArtifact { id, stage, artifact } => {
                self.workflows.record_artifact(id, *stage, artifact.clone())?;
            }
            FactoryWalOp::WorkflowRecordExit { id, exit } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    w.last_exit = *exit;
                }
            }
            FactoryWalOp::AssetRegister(a) => {
                // I-2 / n-7：资产记录登记与 daemon 处理器同一校验（该 ID 已有市场版本 / 旧资产补录时
                // 须声明属主空间且与之一致；共享目录不得与另一条资产记录相同）。被拒的行按既有重放
                // 语义由 `load` 跳过并打印行号。
                self.market.replay_asset_registration(&self.assets, a)?;
                self.assets.register(a.clone())?;
            }
            FactoryWalOp::AssetPromote { id, by, at_ms } => {
                self.market.promote_legacy_asset(
                    &mut self.assets,
                    &self.builds,
                    &self.designs,
                    &self.requirements,
                    id,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::KnowledgeDiscarded { dispatch, item } => {
                self.knowledge.record_discard(dispatch, item)?;
            }
            FactoryWalOp::KnowledgeSearch { aid, dispatch, record } => {
                self.knowledge.record_search(*aid, dispatch, record)?;
            }
            FactoryWalOp::Knowledge(event) => { self.apply_knowledge(event)?; }
            FactoryWalOp::TicketSubmitted { ticket, owner, submitter, actor, at_ms } => {
                if submitter.as_ref().is_some_and(|m| m.principal != *actor || owner.as_ref().is_none_or(|o| o.organization != m.organization || o.space_id != ticket.space_id)) {
                    return Err("工单上报人归属无效".into());
                }
                self.tickets.open_recorded(ticket.clone(), submitter.clone(), actor, *at_ms)?;
                if let Some(owner) = owner {
                    self.knowledge.sources.insert(ticket.id.clone(), owner.clone());
                }
            }
            FactoryWalOp::TicketUpdated { id, event, delegate, workflow } => {
                // 转研工单和五态工作项共同提交。重放失败也不能留下半个状态。
                match (&event.step, workflow) {
                    (crate::tickets::TicketStep::Escalated { workflow_id }, Some(w))
                        if workflow_id == &w.id && self.tickets.get(id).is_some_and(|t| t.space_id == w.space_id) => {
                            let mut workflows = self.workflows.clone();
                            workflows.create((**w).clone())?;
                            self.tickets.update(id, event, None)?;
                            self.workflows = workflows;
                        }
                    (crate::tickets::TicketStep::Escalated { .. }, _) | (_, Some(_)) => return Err("转研工作项与工单不匹配".into()),
                    _ => self.tickets.update(id, event, delegate.as_ref())?,
                }
            }
            FactoryWalOp::ScopedTicket { ticket, owner } => {
                self.tickets.open(ticket.clone())?;
                // 只有在重放开单这一刻归档已发生且空间树已按原项目重建，才有本代证明。
                // 不能在加载快照时从今天的同名空间反推，也不补造 Opened 或提交人。
                if self.budgets.archived_department(&ticket.space_id).is_some()
                    && owner.space_id == ticket.space_id
                    && self.spaces.project_of(&ticket.space_id) == Some(owner.project.as_str())
                {
                    self.tickets.records.entry(ticket.id.clone()).or_default().opened_after_archive = true;
                }
                self.knowledge.sources.insert(ticket.id.clone(), owner.clone());
            }
            FactoryWalOp::TicketOpen(t) => {
                self.tickets.open(t.clone())?;
            }
            FactoryWalOp::TicketTriage { id, ops_owner } => {
                self.tickets.triage(id, ops_owner.clone())?;
            }
            FactoryWalOp::TicketEscalate { id, workflow_id } => {
                self.tickets.escalate(id, workflow_id.clone())?;
            }
            FactoryWalOp::TicketResolve { id, resolution } => {
                self.tickets.resolve(id, resolution.clone())?;
            }
            FactoryWalOp::TicketClose { id } => {
                self.tickets.close(id)?;
            }
            FactoryWalOp::ToolGrant { aid, slots, workspace, context, dispatch_receipt } => {
                if dispatch_receipt.as_ref().is_some_and(|r| context.is_none() || r.len() != 64 || !r.bytes().all(|b| b.is_ascii_hexdigit())) {
                    return Err("派发回执缺少有效的上下文或请求指纹".into());
                }
                if *aid == 0 {
                    return Err("工具授权的 aid 不能为 0".into());
                }
                if slots.iter().any(|s| s.is_empty()) {
                    return Err(format!("工具授权 aid={aid} 含空槽位"));
                }
                if !workspace.is_absolute() {
                    return Err(format!("工具授权 aid={aid} 的 workspace 不是绝对路径: {}", workspace.display()));
                }
                if let Some(context) = context {
                    self.knowledge.bind(context, *aid, slots)?;
                } else {
                    self.knowledge.live.remove(aid);
                }
                if let Some(receipt) = dispatch_receipt {
                    self.budgets.dispatch_grants.insert((*aid, receipt.clone()));
                }
                self.tool_grants
                    .insert(*aid, ToolGrantRecord { slots: slots.clone(), workspace: workspace.clone() });
            }
            FactoryWalOp::ToolRevoke { aid } => {
                self.tool_grants.remove(aid);
                self.knowledge.live.remove(aid);
            }
            FactoryWalOp::CountersignAppend(record) => {
                self.countersigns.append(record.clone())?;
            }
            FactoryWalOp::MembershipsConfigured => self.memberships_configured = true,
            FactoryWalOp::MembershipBaseline(records) => {
                self.memberships_configured = true;
                self.membership_baseline.clone_from(records);
            }
            FactoryWalOp::RevocationAdvance {
                organization,
                space,
                principal,
                post,
                revoked_through,
            } => {
                if *revoked_through == 0 {
                    return Err("撤销水位必须不小于 1".into());
                }
                let key = RevocationKey {
                    organization: organization.clone(),
                    space: space.clone(),
                    principal: principal.clone(),
                    post: post.clone(),
                };
                key.validate()?;
                self.revocations.advance(&key, *revoked_through);
            }
            FactoryWalOp::TemplateRegister(template) => {
                self.templates.register(template.clone())?;
            }
            FactoryWalOp::TemplateInstanceStart(inst) => {
                inst.validate()?;
                if self.template_instances.contains_key(&inst.instance_id) {
                    return Err(format!("模板实例已存在，拒绝重复创建: {}", inst.instance_id));
                }
                self.template_instances.insert(inst.instance_id.clone(), inst.clone());
            }
            FactoryWalOp::TemplateInstanceState(inst) => {
                inst.validate()?;
                if !self.template_instances.contains_key(&inst.instance_id) {
                    return Err(format!("模板实例不存在，状态更新被拒: {}", inst.instance_id));
                }
                self.template_instances.insert(inst.instance_id.clone(), inst.clone());
            }
            FactoryWalOp::WorkflowEventCommit { instance, event } => {
                // 07.2 同事务校验：先过实例（存在 + 结构自洽）与事件（幂等/因果）的
                // 全部校验再落状态——commit 的检查先于其任何变更，任一半被拒则整条
                // 拒绝，实例与事件日志都不动。
                instance.validate()?;
                if !self.template_instances.contains_key(&instance.instance_id) {
                    return Err(format!("模板实例不存在，事件提交被拒: {}", instance.instance_id));
                }
                self.events.commit_in_spaces(&self.spaces, event.clone())?;
                self.template_instances.insert(instance.instance_id.clone(), instance.clone());
            }
            FactoryWalOp::EventCursorConfirm { subscriber, cursor }
            | FactoryWalOp::EventMaintenance { subscriber, cursor, .. } => {
                self.events.confirm(subscriber, *cursor)?;
            }
            FactoryWalOp::EventRegister { subscriber, registration, .. } => {
                self.events.register(subscriber, registration)?;
            }
            FactoryWalOp::EventUnregister { subscriber, generation, .. } => self.events.unregister(subscriber, generation)?,
            FactoryWalOp::EventPageDelivered { subscriber, page, .. } => {
                self.events.deliver_page(subscriber, page)?;
            }
            FactoryWalOp::EventPageAck { subscriber, generation, page, .. } => {
                self.events.ack_page(subscriber, generation, page)?;
            }
            FactoryWalOp::RequirementImport(record) => {
                self.requirements.import(record.clone())?;
            }
            FactoryWalOp::RequirementItemConfirm { organization, set_id, rev, item_id, by, at_ms } => {
                self.requirements.confirm_item(organization, set_id, *rev, item_id, by, *at_ms)?;
            }
            FactoryWalOp::RequirementReportSubmit { organization, set_id, rev, specialist, record } => {
                self.requirements
                    .record_report(organization, set_id, *rev, *specialist, record.clone())?;
            }
            FactoryWalOp::RequirementReportReject {
                organization,
                set_id,
                rev,
                specialist,
                adjudicator,
                reason,
                at_ms,
            } => {
                self.requirements
                    .reject_report(organization, set_id, *rev, *specialist, adjudicator, reason, *at_ms)?;
            }
            FactoryWalOp::RequirementAdjudicate {
                organization,
                set_id,
                rev,
                left,
                right,
                outcome,
                adjudicator,
                reason,
                at_ms,
            } => {
                self.requirements
                    .adjudicate(organization, set_id, *rev, left, right, *outcome, adjudicator, reason, *at_ms)?;
            }
            FactoryWalOp::RequirementFreeze { .. } | FactoryWalOp::MilestoneSchedule { .. }
            | FactoryWalOp::RequirementDraftGenerate { .. } | FactoryWalOp::RequirementDraftIssue { .. }
            | FactoryWalOp::RequirementVersionPlan { .. } | FactoryWalOp::RequirementDispatchUpdate { .. }
            | FactoryWalOp::RequirementChangeConfirm { .. } => self.apply_baseline(op, None)?,
            FactoryWalOp::RequirementChangeAnalyze { .. } | FactoryWalOp::RequirementExternalUpdate { .. } => {
                self.apply_impact(op, None)?;
            }
            FactoryWalOp::StandardsRegister(record) => {
                self.standards.register_standard(record.clone())?;
            }
            FactoryWalOp::StandardsControl { standard_id, version, by, at_ms } => {
                self.standards.control_standard(standard_id, version, by, *at_ms)?;
            }
            FactoryWalOp::StandardsClauseRegister(clause) => {
                self.standards.register_clause(clause.clone())?;
            }
            FactoryWalOp::StandardsAdjudicate {
                left,
                right,
                outcome,
                adjudicator,
                basis,
                at_ms,
            } => {
                self.standards
                    .adjudicate(left, right, outcome.clone(), adjudicator, basis, *at_ms)?;
            }
            FactoryWalOp::StandardsClauseSignoff(signoff) => {
                self.standards.register_signoff(signoff.clone())?;
            }
            FactoryWalOp::StandardsTemplateRegister(template) => {
                self.standards.register_template(template.clone())?;
            }
            FactoryWalOp::StandardsTemplateAuthorize { template_id, version, by, at_ms } => {
                self.standards.authorize_template(template_id, version, by, *at_ms)?;
            }
            FactoryWalOp::Gjb438cExportCreate {
                export_id,
                template_id,
                template_version,
                organization,
                space_id,
                object_type,
                artifact_digest,
                input,
                references,
                by,
                at_ms,
            } => {
                // 重放与写路径同源：由输入确定性重建导出物（内容不随 op 携带）
                self.standards.create_export(
                    export_id,
                    template_id,
                    template_version,
                    organization,
                    space_id,
                    object_type,
                    artifact_digest,
                    input,
                    references,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::EvidenceRegister(record) => {
                self.standards.register_evidence(record.clone())?;
            }
            FactoryWalOp::ProvenanceToolRegister(tool) => {
                self.provenance.register_tool(tool.clone())?;
            }
            FactoryWalOp::ProvenancePolicyRegister(record) => {
                self.provenance.register_policy(record.clone())?;
            }
            FactoryWalOp::ProvenancePolicyControl { policy_id, version, by, at_ms } => {
                self.provenance.control_policy(policy_id, version, by, *at_ms)?;
            }
            FactoryWalOp::ProvenanceBindingRegister(binding) => {
                // 变更记录由登记确定性推导（内容不随 op 携带，重放始终同源）
                self.provenance.register_build_binding(binding.clone(), &self.builds, &self.designs)?;
            }
            FactoryWalOp::ProvenanceSignatureVerify {
                verification_id,
                organization,
                space_id,
                artifact_digest,
                policy_id,
                policy_version,
                submission,
                by,
                at_ms,
            } => {
                self.provenance.verify_signature(
                    verification_id,
                    organization,
                    space_id,
                    artifact_digest,
                    policy_id,
                    policy_version,
                    submission,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::ProvenanceSignerRevocation(record) => {
                self.provenance.record_signer_revocation(record.clone())?;
            }
            FactoryWalOp::ProvenanceRulePackSet(pack) => {
                self.provenance.set_rule_pack(pack.clone())?;
            }
            FactoryWalOp::ProvenanceExceptionRegister(exception) => {
                self.provenance.register_exception(exception.clone())?;
            }
            FactoryWalOp::PromotionStageRegister(entry) => {
                self.promotions.register_stage(entry.clone())?;
            }
            FactoryWalOp::PromotionCreate(request) => {
                // 重放与写路径同源：五项重核在 op 记录的判定时刻重算（不缓存旧判定）
                self.promotions.promote_for_build(request, &self.standards, &self.provenance,
                    &self.builds, &self.designs, &self.requirements)?;
            }
            FactoryWalOp::ClassificationMarkSet(mark) => {
                self.promotions.set_classification(mark.clone())?;
            }
            FactoryWalOp::CrossDomainApprovalRegister(approval) => {
                self.promotions.register_cross_domain_approval(approval.clone())?;
            }
            FactoryWalOp::AssessmentRegister(record) => {
                self.promotions.register_assessment(record.clone())?;
            }
            FactoryWalOp::TestResultRegister(record) => {
                self.promotions.register_test_for_build(record.clone(), &self.builds)?;
            }
            FactoryWalOp::ReleaseQualityGate {
                evaluation_id,
                organization,
                space_id,
                artifact_digest,
                subject,
                by,
                at_ms,
            } => {
                // 评价内容由已落地的测试结果记录确定性重建（不随 op 携带）
                self.promotions.release_quality_gate(
                    evaluation_id,
                    organization,
                    space_id,
                    artifact_digest,
                    subject,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::AssuranceScopeConfirm(confirmation) => {
                self.promotions
                    .confirm_assurance_scope(confirmation.clone(), &self.standards)?;
            }
            FactoryWalOp::AssuranceMaterialsRegister(materials) => {
                self.promotions.register_assurance_materials(materials.clone())?;
            }
            FactoryWalOp::PolicyVersionRegister(record) => {
                self.promotions.register_policy_version(record.clone())?;
            }
            FactoryWalOp::PolicyVersionControl { policy_id, version, by, at_ms } => {
                self.promotions
                    .control_policy_version(policy_id, version, by, *at_ms)?;
            }
            FactoryWalOp::WorkOrderPin {
                work_order_id,
                organization,
                space_id,
                policy_id,
                by,
                at_ms,
            } => {
                self.promotions
                    .pin_work_order(work_order_id, organization, space_id, policy_id, by, *at_ms)?;
            }
            FactoryWalOp::ReplayAuthorizationRegister(authorization) => {
                self.promotions.register_replay_authorization(authorization.clone())?;
            }
            FactoryWalOp::PolicyReplay { replay_id, work_order_id, by, at_ms } => {
                self.promotions
                    .replay_work_order(replay_id, work_order_id, by, *at_ms)?;
            }
            FactoryWalOp::ApprovalObjectBind(binding) => {
                self.promotions.bind_approval_object(binding.clone())?;
            }
            FactoryWalOp::QualityApprove(request) => {
                // 重放与写路径同源：审批时刻重核在 op 记录的判定时刻重算（不缓存旧判定）
                self.promotions.approve_for_build(request, &self.standards, &self.provenance, &self.builds, &self.designs)?;
            }
            FactoryWalOp::DesignCandidateRegister(record) => {
                self.designs.register_candidate(&self.requirements, record.clone())?;
            }
            FactoryWalOp::DesignCandidateRevise { organization, candidate_id, content, by, at_ms } => {
                self.designs
                    .revise_candidate(&self.requirements, organization, candidate_id, content.clone(), by, *at_ms)?;
            }
            FactoryWalOp::DesignCandidateDecide { organization, candidate_id, adopt, reason, by, at_ms } => {
                self.designs
                    .decide_candidate(organization, candidate_id, *adopt, reason, by, *at_ms)?;
            }
            FactoryWalOp::DesignElementRegister(record) => {
                self.designs.register_element(record.clone())?;
            }
            FactoryWalOp::DesignElementRevise { organization, element_id, element_type, anchor, by, at_ms } => {
                self.designs
                    .revise_element(organization, element_id, element_type, anchor, by, *at_ms)?;
            }
            FactoryWalOp::DesignElementRecheck { organization, element_id, by, at_ms } => {
                self.designs.recheck_element(organization, element_id, by, *at_ms)?;
            }
            FactoryWalOp::DesignLinkRegister(record) => {
                self.designs.register_link(record.clone())?;
            }
            FactoryWalOp::DesignInterfaceRegister(record) => {
                self.designs.register_interface(record.clone())?;
            }
            FactoryWalOp::DesignInterfaceRevise {
                organization,
                candidate_id,
                interface_id,
                version,
                direction,
                protocol,
                endpoint_element_id,
                contract_digest,
                by,
                at_ms,
            } => {
                self.designs.revise_interface(
                    organization,
                    candidate_id,
                    interface_id,
                    version,
                    *direction,
                    protocol,
                    endpoint_element_id,
                    contract_digest,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::DesignInterfaceControl { organization, candidate_id, interface_id, version, by, at_ms } => {
                self.designs
                    .control_interface(organization, candidate_id, interface_id, version, by, *at_ms)?;
            }
            FactoryWalOp::DesignPrototypeRegister(record) => {
                self.designs.register_prototype(record.clone())?;
            }
            FactoryWalOp::DesignBindingRegister { organization, candidate_id, binding_id, target, by, at_ms } => {
                self.designs.bind(
                    &self.requirements,
                    organization,
                    candidate_id,
                    binding_id,
                    target.clone(),
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::DesignBindingWithdraw { organization, candidate_id, binding_id, reason, by, at_ms } => {
                self.designs
                    .withdraw_binding(organization, candidate_id, binding_id, reason, by, *at_ms)?;
            }
            FactoryWalOp::DesignDependencyRegister(record) => {
                self.designs.register_dependent(record.clone())?;
            }
            FactoryWalOp::DesignDependencyRebuild { organization, kind, dependency_id, interfaces, by, at_ms } => {
                self.designs
                    .rebuild_dependent(organization, *kind, dependency_id, interfaces, by, *at_ms)?;
            }
            FactoryWalOp::DesignReviewSubmit {
                organization,
                candidate_id,
                review_id,
                conclusion,
                comment,
                export_digest,
                reviewer,
                at_ms,
            } => {
                self.designs.submit_review(
                    &self.provenance,
                    &self.requirements,
                    organization,
                    candidate_id,
                    review_id,
                    *conclusion,
                    comment,
                    export_digest.clone(),
                    reviewer,
                    *at_ms,
                )?;
            }
            FactoryWalOp::DesignInterfaceFreeze { organization, candidate_id, export_digest, by, at_ms } => {
                self.designs.freeze_interfaces(
                    &self.provenance,
                    &self.requirements,
                    organization,
                    candidate_id,
                    export_digest.clone(),
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::DesignModelerReceiptRegister(record) => {
                self.designs.register_receipt(&self.provenance, record.clone())?;
            }
            FactoryWalOp::BuildContextRegister(record) => {
                if let crate::build::WorkRef::WorkItem { id } = &record.work {
                    if !crate::change::impact::workflow_owner_matches(self, &record.organization, &record.space_id, id) {
                        return Err(format!("上下文引用的工单 {id} 与原始归属不一致"));
                    }
                }
                self.builds.register_context(&self.requirements, &self.workflows, record.clone())?;
            }
            FactoryWalOp::BuildContextDispatch { organization, context_id, source, by, at_ms } => {
                self.builds.dispatch_context(organization, context_id, *source, by, *at_ms)?;
            }
            FactoryWalOp::BuildContextAdvance {
                organization,
                context_id,
                context_version,
                source_commit,
                commit_digest,
                by,
                at_ms,
            } => {
                self.builds.advance_context(
                    organization,
                    context_id,
                    *context_version,
                    source_commit,
                    commit_digest,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildContextState { organization, context_id, action, by, at_ms } => {
                self.builds.apply_context_state(organization, context_id, action, by, *at_ms)?;
            }
            FactoryWalOp::BuildChangeRegister(record) => {
                if let Some(ctx) = self.builds.contexts.get(&record.context_id) {
                    if let crate::build::WorkRef::WorkItem { id } = &ctx.work {
                        if !crate::change::impact::workflow_owner_matches(self, &record.organization, &record.space_id, id) {
                            return Err(format!("变更上下文的工单 {id} 与原始归属不一致"));
                        }
                    }
                }
                self.builds.register_change(&self.requirements, &self.designs, record.clone())?;
            }
            FactoryWalOp::BuildChangeRevise {
                organization,
                change_id,
                context_version,
                proposed_commit,
                commit_digest,
                patch_digest,
                patch,
                by,
                at_ms,
            } => {
                self.builds.revise_change(
                    organization,
                    change_id,
                    *context_version,
                    proposed_commit,
                    commit_digest,
                    patch_digest,
                    patch,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildChangeState { organization, change_id, action, by, at_ms } => {
                self.builds.apply_change_state(organization, change_id, action, by, *at_ms)?;
            }
            FactoryWalOp::BuildDiffRegister {
                organization,
                diff_id,
                change_id,
                context_version,
                files,
                summary,
                by,
                at_ms,
            } => {
                self.builds.register_diff(
                    organization,
                    diff_id,
                    change_id,
                    *context_version,
                    files.clone(),
                    summary,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildConfirmationSubmit {
                organization,
                confirmation_id,
                change_id,
                diff_id,
                context_version,
                accept,
                reason,
                by,
                at_ms,
            } => {
                self.builds.confirm_diff(
                    organization,
                    confirmation_id,
                    change_id,
                    diff_id,
                    *context_version,
                    *accept,
                    reason,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildMergeRecord {
                organization,
                merge_id,
                change_id,
                confirmation_id,
                context_version,
                commit_id,
                commit_digest,
                artifact_digest,
                by,
                at_ms,
            } => {
                self.builds.record_merge(
                    &self.designs,
                    organization,
                    merge_id,
                    change_id,
                    confirmation_id,
                    *context_version,
                    commit_id,
                    commit_digest,
                    artifact_digest,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildProjectRegister(record) => {
                self.builds.register_project(record.clone())?;
            }
            FactoryWalOp::BuildIsolatedCreate(input) => {
                self.builds.create_build(&mut self.designs, input.clone())?;
            }
            FactoryWalOp::BuildExecute { organization, build_id, by, at_ms } => {
                self.builds.execute_build(organization, build_id, by, *at_ms)?;
            }
            FactoryWalOp::BuildGate { organization, build_id, passed, reason, by, at_ms } => {
                if *passed {
                    self.builds.pass_build(&self.designs, organization, build_id, by, *at_ms)?;
                } else {
                    self.builds.fail_build(organization, build_id, reason, by, *at_ms)?;
                }
            }
            FactoryWalOp::BuildPreviewRegister(record) => {
                self.builds.register_preview(&self.designs, record.clone())?;
            }
            FactoryWalOp::BuildRunRecord(input) => {
                self.builds.record_run(input.clone())?;
            }
            FactoryWalOp::BuildPerfBaselineRegister {
                organization,
                baseline_id,
                project_id,
                run_id,
                metric,
                direction,
                max_regression_bps,
                by,
                at_ms,
            } => {
                self.builds.register_baseline(
                    &self.designs,
                    organization,
                    baseline_id,
                    project_id,
                    run_id,
                    metric,
                    *direction,
                    *max_regression_bps,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::BuildCaseRegister(input) => {
                self.builds.register_case(&mut self.designs, &self.requirements, input.clone())?;
            }
            FactoryWalOp::BuildCaseRecheck { organization, case_id, by, at_ms } => {
                self.builds.recheck_case(&self.requirements, organization, case_id, by, *at_ms)?;
            }
            FactoryWalOp::PromotionReportGatedCreate(request) => {
                crate::release::promote_with_report_gate(
                    &mut self.promotions,
                    &mut self.releases,
                    &self.builds,
                    &self.designs,
                    &self.requirements,
                    &self.standards,
                    &self.provenance,
                    request,
                )?;
            }
            FactoryWalOp::ReleaseRegister(record) | FactoryWalOp::ReleaseRegisterChecked { record, .. } => {
                let qa = crate::membership::active_qa(&self.membership_baseline, &self.revocations,
                    &record.organization, &record.space_id, record.at_ms / 1000);
                if let FactoryWalOp::ReleaseRegisterChecked { qa: claimed, .. } = op {
                    if claimed != &qa { return Err("approval-rejected: 在岗 QA 名单与当前成员依据不符".into()); }
                }
                self.register_product(record,&qa)?;
            }
            FactoryWalOp::PipelineFailureRegister(record) => {
                self.releases.register_failure(&self.builds, record.clone())?;
            }
            FactoryWalOp::PipelineFailureTicketHandoff { failure_id, ticket_id, by, at_ms } => {
                self.releases
                    .hand_off_failure(&mut self.tickets, failure_id, ticket_id, by, *at_ms)?;
            }
            FactoryWalOp::MarketVersionRegister(record) => {
                self.market.register_version(&self.assets, record.clone())?;
            }
            FactoryWalOp::MarketVersionSupplement {
                component_id,
                version,
                license,
                source,
                quality,
                by,
                at_ms,
            } => {
                self.market.supplement_version(
                    &self.builds,
                    component_id,
                    version,
                    license.clone(),
                    source.clone(),
                    quality.clone(),
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::MarketLegacySupplement(record) => {
                self.market
                    .supplement_legacy(&self.builds, &self.assets, record.clone())?;
            }
            FactoryWalOp::MarketAssemblyConsume { usages } => {
                self.market.append_usages_in_spaces(&self.spaces, usages.clone())?;
            }
            FactoryWalOp::MarketEncapsulate(input) => {
                self.market.encapsulate(&self.assets, input.clone())?;
            }
            FactoryWalOp::MarketGrantRegister(record) => {
                self.market.register_grant(record.clone())?;
            }
            FactoryWalOp::MarketConsume(input) => {
                self.market.consume_in_spaces(&self.spaces, input.clone())?;
            }
            FactoryWalOp::MarketAcceptanceRegister(record) => {
                self.market.register_acceptance(record.clone())?;
            }
            FactoryWalOp::MarketVersionPromote { component_id, version, by, at_ms } => {
                self.market.promote_version(
                    &self.builds,
                    &self.designs,
                    &self.requirements,
                    component_id,
                    version,
                    by,
                    *at_ms,
                )?;
            }
            FactoryWalOp::MarketVersionRevoke {
                component_id,
                version,
                reason,
                by,
                at_ms,
                notices,
            } => {
                // F-9：`load` 逐行就地 apply、失败只跳过该行——两步变更必须先做完全部纯校验，
                // 再动版本状态（否则 `append_notices` 失败会留下「已撤回但通知不全」的半应用状态）。
                for notice in notices {
                    notice.validate()?;
                }
                self.market.revoke_version(component_id, version, reason, by, *at_ms)?;
                // 10.3：撤回与通知同一条 WAL 事务；旧行没有 notices 字段，重放时通知为空。
                self.previews.append_notices(notices.clone())?;
            }
            FactoryWalOp::BlueprintApply { blueprint_id, op, by, at_ms } => {
                self.blueprints.apply_op(blueprint_id, op, by, *at_ms)?;
            }
            FactoryWalOp::PreviewApply { op } => {
                self.previews.apply_op(op)?;
            }
            FactoryWalOp::FirmwareApply { op } => {
                self.firmware.apply_op(op)?;
            }
            FactoryWalOp::NodeRegister { node } => {
                if node.node_id.is_empty() {
                    return Err("节点 ID 不能为空".into());
                }
                if node.token_sha256.is_empty() {
                    return Err(format!("节点 {} 缺少 token 摘要", node.node_id));
                }
                if node.capacity == 0 {
                    return Err(format!("节点 {} 的容量必须不小于 1", node.node_id));
                }
                if node.teams.is_empty() {
                    return Err(format!("节点 {} 的团队列表不能为空", node.node_id));
                }
                // A valid rotation and invalidation are one durable operation. A
                // rejected registration must not retire the existing credential.
                if self.nodes.get(&node.node_id).is_some_and(|n| n.token_sha256 != node.token_sha256) {
                    for lease in &mut self.leases {
                        if lease.state == LeaseState::Held && lease.node_id == node.node_id
                            && self.inspections.contains_key(&lease.task_id)
                        {
                            lease.state = LeaseState::Expired;
                            if let Some(task) = self.tasks.get_mut(&lease.task_id) {
                                if task.state == TaskState::Dispatched { task.state = TaskState::Queued; }
                            }
                        }
                    }
                }
                self.nodes.insert(node.node_id.clone(), node.clone());
            }
            FactoryWalOp::NodeState { node_id, state } => {
                let Some(node) = self.nodes.get_mut(node_id) else {
                    return Err(format!("节点不存在，拒绝状态转换: {node_id}"));
                };
                node.state = *state;
            }
            FactoryWalOp::TeamProfileSet { profile } => {
                if profile.team.is_empty() {
                    return Err("团队名不能为空".into());
                }
                // Expire the affected inspections in this same WAL transition.
                // A later regrant, even before the next poll, cannot revive them.
                for lease in &mut self.leases {
                    if lease.state != LeaseState::Held || !self.inspections.contains_key(&lease.task_id) {
                        continue;
                    }
                    let Some(task) = self.tasks.get_mut(&lease.task_id) else { continue };
                    if task.team == profile.team && (!profile.spaces.contains(&task.space_id)
                        || !profile.lines.contains(&task.line)
                        || self.spaces.department_of(&task.space_id).as_ref().ok() != Some(&profile.department)) {
                        lease.state = LeaseState::Expired;
                        if task.state == TaskState::Dispatched { task.state = TaskState::Queued; }
                    }
                }
                self.teams.insert(profile.team.clone(), profile.clone());
            }
            FactoryWalOp::InspectionSubmit { task, root_digest, origin } => {
                if task.task_id.is_empty() || !task.sandbox_required || task.workspace.is_empty()
                    || task.state != TaskState::Queued || root_digest.len() != 64
                    || !root_digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    return Err("invalid inspection approval".into());
                }
                if !self.tasks.contains_key(&task.task_id) {
                    self.inspections.insert(task.task_id.clone(), InspectionApproval {
                        origin: origin.clone(), root_digest: root_digest.clone(), receipt_owner: None,
                    });
                    self.tasks.insert(task.task_id.clone(), task.clone());
                }
            }
            FactoryWalOp::TaskSubmit { task } => {
                if task.task_id.is_empty() {
                    return Err("任务 ID 不能为空".into());
                }
                // 同 task_id 已存在（重放或进度已推进）：不覆盖进度，幂等跳过。
                if !self.tasks.contains_key(&task.task_id) {
                    self.tasks.insert(task.task_id.clone(), task.clone());
                }
            }
            FactoryWalOp::TaskLease { lease } => {
                if lease.attempt == 0 {
                    return Err(format!("任务 {} 的租约尝试号必须从 1 起", lease.task_id));
                }
                let Some(task) = self.tasks.get(&lease.task_id) else {
                    return Err(format!("任务不存在，拒绝落租约: {}", lease.task_id));
                };
                if matches!(task.state, TaskState::Completed | TaskState::Cancelled) {
                    return Err(format!("任务 {} 已结束，拒绝新租约", lease.task_id));
                }
                let duplicate = self
                    .leases
                    .iter()
                    .any(|l| l.task_id == lease.task_id && l.attempt == lease.attempt);
                if !duplicate {
                    // 一个任务同时至多一个 Held：同任务旧 Held 租约先置 Released。
                    for l in self.leases.iter_mut() {
                        if l.task_id == lease.task_id && l.state == LeaseState::Held {
                            l.state = LeaseState::Released;
                        }
                    }
                    self.leases.push(lease.clone());
                    if let Some(task) = self.tasks.get_mut(&lease.task_id) {
                        task.state = TaskState::Dispatched;
                    }
                }
            }
            FactoryWalOp::TaskSettled { task_id, attempt, node_id, digest, summary, at_ms } => {
                let max_attempt = self
                    .leases
                    .iter()
                    .filter(|l| l.task_id == *task_id)
                    .map(|l| l.attempt)
                    .max()
                    .unwrap_or(0);
                if *attempt == 0 || *attempt != max_attempt {
                    return Err(format!(
                        "旧尝试号结果，幂等拒绝: task={task_id} attempt={attempt} max={max_attempt}"
                    ));
                }
                let Some(idx) = self.leases.iter().rposition(|l| {
                    l.task_id == *task_id && l.attempt == *attempt && l.node_id == *node_id
                }) else {
                    return Err(format!(
                        "租约不存在或节点不符，拒绝结果: task={task_id} attempt={attempt} node={node_id}"
                    ));
                };
                if self.leases[idx].state != LeaseState::Held {
                    return Err(format!(
                        "租约已非 Held，拒绝重复提交: task={task_id} attempt={attempt} state={:?}",
                        self.leases[idx].state
                    ));
                }
                let Some(task) = self.tasks.get_mut(task_id) else {
                    return Err(format!("任务不存在，拒绝结果: {task_id}"));
                };
                if matches!(task.state, TaskState::Completed | TaskState::Cancelled) {
                    return Err(format!("任务已结束，拒绝结果: {task_id}"));
                }
                task.state = TaskState::Completed;
                self.leases[idx].state = LeaseState::Committed;
                if let Some(approval) = self.inspections.get_mut(task_id) {
                    approval.receipt_owner = self.nodes.get(node_id).map(|n| n.token_sha256.clone());
                }
                self.task_results.insert(
                    task_id.clone(),
                    TaskResult {
                        task_id: task_id.clone(),
                        attempt: *attempt,
                        node_id: node_id.clone(),
                        digest: digest.clone(),
                        summary: summary.clone(),
                        at_ms: *at_ms,
                    },
                );
            }
            FactoryWalOp::TaskCancelled { task_id, .. } => {
                let Some(task) = self.tasks.get_mut(task_id) else {
                    return Err(format!("任务不存在，拒绝取消: {task_id}"));
                };
                if matches!(task.state, TaskState::Completed | TaskState::Cancelled) {
                    return Ok(());
                }
                task.state = TaskState::Cancelled;
                for l in self.leases.iter_mut() {
                    if l.task_id == *task_id && l.state == LeaseState::Held {
                        l.state = LeaseState::Released;
                    }
                }
            }
            FactoryWalOp::LeaseExpired { task_id, attempt } => {
                // 只回收匹配 (任务, 尝试号) 的 Held 租约；不存在/已终结/旧尝试号幂等忽略。
                let idx = self.leases.iter().position(|l| {
                    l.task_id == *task_id && l.attempt == *attempt && l.state == LeaseState::Held
                });
                let Some(idx) = idx else {
                    return Ok(());
                };
                self.leases[idx].state = LeaseState::Expired;
                // 租约终结后任务回 Queued，等待下一次 claim 以递增尝试号重分配。
                if let Some(task) = self.tasks.get_mut(task_id) {
                    if task.state == TaskState::Dispatched {
                        task.state = TaskState::Queued;
                    }
                }
            }
            FactoryWalOp::RolloutEnvironmentSet { env } => {
                self.rollouts.set_environment(env.clone())?;
            }
            FactoryWalOp::RolloutRollbackPointSet { point } => {
                self.rollouts.set_rollback_point(point.clone())?;
            }
            FactoryWalOp::RolloutPlanSubmit { plan } => {
                self.rollouts.submit_plan(plan.clone())?;
            }
            FactoryWalOp::RolloutPlanApprove {
                plan_id,
                approver,
                approved_at_ms,
                valid_until_ms,
            } => {
                self.rollouts.approve_plan(
                    plan_id,
                    approver,
                    *approved_at_ms,
                    *valid_until_ms,
                )?;
            }
            FactoryWalOp::RolloutBatchStart { batch, executor, at_ms } => {
                self.rollouts.start_batch(batch.clone(), executor, *at_ms)?;
            }
            FactoryWalOp::RolloutBatchActivate { batch_id, executor, at_ms } => {
                self.rollouts.activate_batch(batch_id, executor, *at_ms)?;
            }
            FactoryWalOp::RolloutReceiptAssess { receipt, at_ms } => {
                self.rollouts.assess_receipt(receipt.clone(), *at_ms)?;
            }
            FactoryWalOp::RolloutBatchCreate { batch } => {
                self.rollouts.create_batch(batch.clone())?;
            }
            FactoryWalOp::RolloutBatchState { batch_id, state, reason } => {
                self.rollouts.replay_batch_state(batch_id, *state, reason.clone())?;
            }
            FactoryWalOp::RolloutReceiptRecord { receipt } => {
                self.rollouts.record_receipt(receipt.clone())?;
            }
            FactoryWalOp::RolloutRollback {
                plan_id,
                batch_id,
                authorized_by,
                at_ms,
            } => {
                self.rollouts
                    .apply_rollback(plan_id, batch_id, authorized_by, *at_ms)?;
            }
            FactoryWalOp::IncidentOpen { incident } => {
                let ticket_exists = self.tickets.get(&incident.ticket_id).is_some();
                self.incidents.open_incident(incident.clone(), ticket_exists)?;
            }
            FactoryWalOp::IncidentEvidenceAdd { incident_id, evidence } => {
                self.incidents.add_evidence(incident_id, evidence.clone())?;
            }
            FactoryWalOp::IncidentReportRecord { report } => {
                self.incidents.record_report(report.clone())?;
            }
            FactoryWalOp::IncidentRecoveryRecord { incident_id, attempt, succeeded } => {
                self.incidents
                    .record_recovery(incident_id, *attempt, *succeeded)?;
            }
            FactoryWalOp::IncidentFixRegister { fix } => {
                self.incidents.register_fix(fix.clone())?;
            }
            FactoryWalOp::IncidentFixReview { fix_id, reviewer, accepted, at_ms } => {
                self.incidents
                    .review_fix(fix_id, reviewer, *accepted, *at_ms)?;
            }
            FactoryWalOp::IncidentKnowledgePublish { entry } => {
                self.incidents.publish_knowledge(entry.clone())?;
            }
            FactoryWalOp::IncidentTimelineRecord { incident_id, entry } => {
                self.incidents.record_timeline(incident_id, entry.clone())?;
            }
        }
        Ok(())
    }
}

impl FactoryWalOp {
    fn retention_prior(&self) -> Option<&str> {
        match self {
            Self::EventRegister { prior, .. } | Self::EventUnregister { prior, .. }
            | Self::EventPageDelivered { prior, .. } | Self::EventPageAck { prior, .. }
            | Self::EventMaintenance { prior, .. } => Some(prior),
            _ => None,
        }
    }
}

// 仅处理反序列化失败的行。标签只在首键位置识别，不能在普通业务正文里搜索。
fn is_retention_or_revocation_line(line: &[u8]) -> bool {
    const TAGS: &[&str] = &[
        "EventRegister", "EventUnregister", "EventPageDelivered", "EventPageAck", "EventMaintenance",
        "ProvenanceSignerRevocation", "RevocationAdvance",
    ];
    // 最外层左花括号可能丢失或单字节损坏。只容许首键紧跟在这个位置之后。
    let line = line.trim_ascii_start();
    let key = match line {
        [b'"', ..] => line,
        [_, rest @ ..] => rest.trim_ascii_start(),
        [] => return false,
    };
    let mut tokens = serde_json::Deserializer::from_slice(key).into_iter::<String>();
    let args = tokens.next().and_then(Result::ok).and_then(|name| {
        let suffix = key[tokens.byte_offset()..].trim_ascii_start();
        suffix.strip_prefix(b":").map(|body| (name, body))
    });
    let bytes = if let Some((name, body)) = args {
        if TAGS.contains(&name.as_str()) {
            return true;
        }
        body
    } else {
        // 首键或分隔符损坏：只在这里允许首键位置的原始标签前缀。
        if key.strip_prefix(b"\"").is_some_and(|raw| TAGS.iter().any(|tag| raw.starts_with(tag.as_bytes()))) {
            return true;
        }
        let Some(start) = key.iter().position(|b| *b == b'{') else { return false };
        &key[start..]
    };
    // 第一条登记可能是尾行，没有下一条 prior 可作佐证。仅认参数对象的
    // 直接字段，不递归匹配嵌套业务数据。
    let mut body = serde_json::Deserializer::from_slice(bytes);
    serde_json::Value::deserialize(&mut body).is_ok_and(|v| {
        let has = |fields: &[&str]| fields.iter().all(|field| v.get(*field).is_some());
        (v["prior"].is_string() && v["subscriber"].is_string() && v["registration"].is_object())
            || has(&["organization", "space", "principal", "post", "revoked_through"])
            || has(&["organization", "signer", "action", "reason", "by", "at_ms"])
    })
}

/// 加载状态失败的原因。三种情况都拒绝启动：快照读不出、快照解析不了、WAL 读不出。
#[derive(Debug)]
pub enum WalLoadError {
    SnapshotRead { path: PathBuf, source: std::io::Error },
    SnapshotParse { path: PathBuf, source: serde_json::Error },
    WalRead { path: PathBuf, source: std::io::Error },
}

impl std::fmt::Display for WalLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SnapshotRead { path, source } => {
                write!(f, "读取状态快照 {} 失败: {source}", path.display())
            }
            Self::SnapshotParse { path, source } => {
                write!(f, "解析状态快照 {} 失败: {source}", path.display())
            }
            Self::WalRead { path, source } => write!(f, "读取 WAL {} 失败: {source}", path.display()),
        }
    }
}

pub struct FactoryWal {
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    compact_every: usize,
    pending_ops: usize,
}

impl FactoryWal {
    pub fn new(snapshot_path: PathBuf, compact_every: usize) -> Self {
        let wal_path = snapshot_path.with_extension("wal.jsonl");
        Self {
            snapshot_path,
            wal_path,
            compact_every: compact_every.max(1),
            pending_ops: 0,
        }
    }

    /// 加载快照并重放 WAL。
    /// 新写入的基线、变更确认和影响分析共用版本封套，仅旧裸行按历史规则恢复。
    /// 不修改确认回执，也不把旧版可写权限带入恢复后的状态。
    fn decode_operation(line: &[u8]) -> Result<(FactoryWalOp, bool), serde_json::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Current { requirement_v2: FactoryWalOp }
        match serde_json::from_slice::<FactoryWalOp>(line) {
            Ok(op) => {
                let legacy = op.versioned_requirement();
                Ok((op, legacy))
            }
            Err(err) => match serde_json::from_slice::<Current>(line) {
                Ok(row) if row.requirement_v2.versioned_requirement() => Ok((row.requirement_v2, false)),
                _ => Err(err),
            },
        }
    }

    /// 快照或 WAL 不存在视为空；存在但读不出 / 解析不了返回 `Err`（调用方拒绝启动）；
    /// 签发者和成员撤销、受控知识、受管订阅变更不能静默丢失。受管订阅存在时，坏行也可能
    /// 是注销记录，不能恢复旧负责人。未使用新订阅的旧库保留原有坏行容错。
    /// 完整工单授权记录不能静默丢失（可能使强制规则或撤权失效）。
    /// 未写完的工单 JSON 仍按截断行处理，即使后来追加记录已为半行补上换行。
    pub fn load(&self) -> Result<FactoryStateSnapshot, WalLoadError> {
        let mut snap = match std::fs::read_to_string(&self.snapshot_path) {
            Ok(text) => serde_json::from_str::<FactoryStateSnapshot>(&text).map_err(|source| {
                WalLoadError::SnapshotParse { path: self.snapshot_path.clone(), source }
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FactoryStateSnapshot::default(),
            Err(source) => {
                return Err(WalLoadError::SnapshotRead { path: self.snapshot_path.clone(), source })
            }
        };
        let lost_authority = |msg: String| WalLoadError::WalRead {
            path: self.wal_path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg),
        };
        // 必须在无 WAL 提前返回前隔离旧快照，避免同名空间继承历史工单。
        snap.tickets.restore_archives(&snap.budgets);
        snap.events.validate_subscriptions().map_err(&lost_authority)?;
        snap.rollouts.reconcile();
        snap.builds.restore_revision_bindings();
        // WAL 按字节读、逐行严格解析：某一行不是合法 UTF-8（截断或损坏）只影响这一行，
        // 不会被替换字符带进状态；只有真正的 I/O 错误才算 WalRead。
        let bytes = match std::fs::read(&self.wal_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(snap),
            Err(source) => return Err(WalLoadError::WalRead { path: self.wal_path.clone(), source }),
        };
        let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
        // 只重放“与快照同 ID 的最后一个标记”之后的行；找不到标记就全部重放。
        let start = match &snap.compaction_id {
            None => 0,
            Some(id) => lines
                .iter()
                .rposition(|l| {
                    serde_json::from_slice::<CompactionMarker>(l).is_ok_and(|m| &m.id == id)
                })
                .map_or(0, |i| i + 1),
        };
        let mut legacy_rollout_dirty = false;
        for (idx, line) in lines.iter().enumerate().skip(start) {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if serde_json::from_slice::<CompactionMarker>(line).is_ok() {
                continue; // 标记行永不进入 apply
            }
            // 跳过无法解码的验收/撤权记录可能复活历史委托，须拒绝恢复。
            let lost_ticket = || WalLoadError::WalRead {
                path: self.wal_path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData,
                    format!("第 {} 行工单授权记录不可用", idx + 1)),
            };
            let lost_policy = || WalLoadError::WalRead {
                path: self.wal_path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData,
                    format!("第 {} 行知识版本记录不可用", idx + 1)),
            };
            if product::restore_checked(&mut snap, line).map_err(|msg| WalLoadError::WalRead {
                path:self.wal_path.clone(),source:std::io::Error::new(std::io::ErrorKind::InvalidData,format!("第 {} 行产品记录不可用: {msg}",idx+1))
            })? { continue; }
            let rollout_error = |msg: String| WalLoadError::WalRead {
                path: self.wal_path.clone(),
                source: std::io::Error::new(std::io::ErrorKind::InvalidData,
                    format!("第 {} 行发布记录无法安全恢复: {msg}", idx + 1)),
            };
            match Self::decode_operation(line) {
                Ok((op, legacy)) => {
                    if let Some(result) = snap.recover_rollout(&op, &mut legacy_rollout_dirty) {
                        result.map_err(rollout_error)?;
                        continue;
                    }
                    let result = match &op {
                        FactoryWalOp::Knowledge(event) => snap.replay_knowledge(event).map(|_| ()),
                        _ if legacy && op.is_impact_operation() => snap.apply_impact(&op, Some(LegacyRequirement(()))),
                        _ if legacy => snap.apply_baseline(&op, Some(LegacyRequirement(()))),
                        _ => snap.restore_legacy(&op),
                    };
                    if let Err(msg) = result {
                        if matches!(op, FactoryWalOp::TicketSubmitted { .. } | FactoryWalOp::TicketUpdated { .. }) {
                            return Err(lost_ticket());
                        }
                        if product::legacy_product(&op) {
                            return Err(WalLoadError::WalRead {
                                path: self.wal_path.clone(),
                                source: std::io::Error::new(std::io::ErrorKind::InvalidData,
                                    format!("第 {} 行历史产品记录无法迁移: {msg}", idx + 1)),
                            });
                        }
                        if matches!(op, FactoryWalOp::Knowledge(_) | FactoryWalOp::KnowledgeSearch { .. }
                            | FactoryWalOp::KnowledgeDiscarded { .. }) { return Err(lost_policy()); }
                        if matches!(op, FactoryWalOp::ProvenanceSignerRevocation(_) | FactoryWalOp::RevocationAdvance { .. }) {
                            return Err(lost_authority(format!("第 {} 行撤销记录不可用: {msg}", idx + 1)));
                        }
                        if op.retention_prior().is_some()
                            || (snap.events.has_managed() && matches!(op, FactoryWalOp::EventCursorConfirm { .. }))
                        {
                            return Err(lost_authority(format!("第 {} 行订阅记录不可用: {msg}", idx + 1)));
                        }
                        eprintln!("factoryd: WAL 第 {} 行被当前校验拒绝，跳过: {msg}", idx + 1);
                    }
                }
                Err(e) if line.trim_ascii_start().strip_prefix(b"{")
                    .is_some_and(|rest| rest.trim_ascii_start().starts_with(b"\"Rollout")) => {
                    return Err(rollout_error(e.to_string()));
                }
                Err(e) if e.is_eof() && (line.starts_with(br#"{"TicketSubmitted":"#) || line.starts_with(br#"{"TicketUpdated":"#)) => {
                    eprintln!("factoryd: WAL 第 {} 行工单记录截断，跳过", idx + 1);
                }
                Err(_) if line.starts_with(br#"{"TicketSubmitted":"#) || line.starts_with(br#"{"TicketUpdated":"#)
                    || serde_json::from_slice::<serde_json::Value>(line).is_ok_and(|v|
                        v.get("TicketUpdated").is_some() || v.get("TicketSubmitted").is_some()) => return Err(lost_ticket()),
                Err(_) if line.starts_with(br#"{"Knowledge":"#) || serde_json::from_slice::<serde_json::Value>(line)
                    .is_ok_and(|v| v.get("KnowledgeSearch").is_some() || v.get("KnowledgeDiscarded").is_some()) => return Err(lost_policy()),
                Err(e) => {
                    if snap.events.has_managed() || is_retention_or_revocation_line(line) {
                        return Err(lost_authority(format!("第 {} 行损坏，无法确认订阅或撤销状态", idx + 1)));
                    }
                    eprintln!("factoryd: WAL 第 {} 行损坏或截断({e}), 跳过", idx + 1);
                }
            }
        }
        snap.rollouts.reconcile();
        snap.tickets.restore_archives(&snap.budgets);
        Ok(snap)
    }

    /// 以 O_APPEND、0600 打开 WAL。文件非空且末字节不是 `\n`（上次崩溃留下的半行）时先补一个 `\n`，
    /// 避免接下来写入的记录粘在半行后面被当作损坏跳过。
    fn open_wal_for_append(&self) -> std::io::Result<std::fs::File> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.wal_path)?;
        if f.metadata()?.len() > 0 {
            let mut r = std::fs::File::open(&self.wal_path)?;
            r.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            r.read_exact(&mut last)?;
            if last[0] != b'\n' {
                f.write_all(b"\n")?;
            }
        }
        Ok(f)
    }

    /// 追加一条记录。`state` 必须**已经包含** `op`（重放 `op` 之后的状态）：
    /// 压缩在 `op` 写进 WAL 之后用它生成快照，规格 §5 的崩溃表才成立。
    /// 压缩失败时返回 `Err`，此时 `op` 与标记行都已在 WAL 里（崩溃表第 2 行）。
    pub fn append(&mut self, state: &FactoryStateSnapshot, op: &FactoryWalOp) -> std::io::Result<()> {
        self.append_synced(op)?;
        if self.pending_ops >= self.compact_every {
            self.compact(state)?;
            self.pending_ops = 0;
        }
        Ok(())
    }

    /// 有幂等回执的授权：若到压缩边界，先压缩授权前状态，最后才发布授权及回执。
    /// 否则压缩失败后的杀树补偿会与已同步的成功回执矛盾。其他操作仍沿用先追加后压缩。
    pub fn append_receipted_grant(
        &mut self,
        before: &FactoryStateSnapshot,
        op: &FactoryWalOp,
    ) -> std::io::Result<()> {
        if !matches!(op, FactoryWalOp::ToolGrant { dispatch_receipt: Some(_), .. }) {
            return Err(std::io::Error::other("expected a receipted grant"));
        }
        self.append_after_compaction(before, op)
    }

    /// 转研认领与授权回执同样在压缩完成后才提交。失败时旧授权仍无工作项认领，重启即丢弃。
    pub fn append_ticket_claim(
        &mut self,
        before: &FactoryStateSnapshot,
        op: &FactoryWalOp,
    ) -> std::io::Result<()> {
        if !matches!(op, FactoryWalOp::TicketUpdated { workflow: Some(_), .. }) {
            return Err(std::io::Error::other("expected a ticket workflow claim"));
        }
        self.append_after_compaction(before, op)
    }

    fn append_after_compaction(&mut self, before: &FactoryStateSnapshot, op: &FactoryWalOp) -> std::io::Result<()> {
        if self.pending_ops >= self.compact_every - 1 {
            self.compact(before)?;
            self.pending_ops = 0;
        }
        self.append_synced(op)
    }

    fn append_synced(&mut self, op: &FactoryWalOp) -> std::io::Result<()> {
        if let Some(dir) = self.wal_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut line = if op.versioned_requirement() {
            serde_json::to_string(&serde_json::json!({ "requirement_v2": op }))
        } else {
            product::encode(op)
        }.map_err(std::io::Error::other)?;
        line.push('\n');
        let mut f = self.open_wal_for_append()?;
        f.write_all(line.as_bytes())?;
        f.sync_data()?;

        self.pending_ops += 1;
        Ok(())
    }

    /// 压缩：先把标记行追加进 WAL，再原子替换快照，最后清空 WAL。
    /// 任何一步失败都返回 `Err`；崩溃点与恢复结果见规格 §5。
    pub fn compact(&self, state: &FactoryStateSnapshot) -> std::io::Result<()> {
        let id = new_compaction_id();
        let mut snap = state.clone();
        snap.compaction_id = Some(id.clone());
        let body = serde_json::to_vec(&snap).map_err(std::io::Error::other)?;

        // 步骤 1：标记行落盘（O_APPEND，0600）
        if let Some(dir) = self.wal_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut marker = serde_json::to_string(&CompactionMarker { id }).map_err(std::io::Error::other)?;
        marker.push('\n');
        let mut wf = self.open_wal_for_append()?;
        wf.write_all(marker.as_bytes())?;
        wf.sync_data()?;

        // 步骤 2：快照 tmp -> sync_all -> rename -> fsync 父目录
        if let Some(dir) = self.snapshot_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.snapshot_path.with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.snapshot_path)?;
        fsync_parent(&self.snapshot_path)?;

        // 步骤 3：清空 WAL（失败要报错，不吞）。文件若在步骤 1 与步骤 3 之间消失，
        // 按 0600 新建一个空 WAL，而不是让压缩失败停机。
        let wf = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&self.wal_path)?;
        wf.sync_all()?;
        Ok(())
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rollout::{EnvStage, EnvState, PlanState};
    use crate::space::SpaceKind;
    use abi::{ExitReason, Quota};
    use crate::workflow::AgentExit;
    use crate::workflow_template::{TemplateEdge, TemplateNodeDef};
    use std::collections::BTreeMap;

    #[test]
    fn wal_recovers_uncompacted_ops_and_tolerates_truncated_tail() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-p1".into(),
            name: "P1 部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 50_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 模拟 kill -9 导致的 WAL 尾行截断
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"broken-half-line").unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert!(recovered.spaces.get("dept-p1").is_some(), "已提交 WAL 必须完整恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_replays_stage_exit_records_including_clears() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-exit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let item = WorkItem {
            id: "wf-exit".into(),
            space_id: "s".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: "/w".into(),
            line: "main".into(),
            current_stage: Stage::ArchDesign,
            status: WorkItemStatus::Running { aid: 4 },
            author: String::new(),
            created_at_ms: 0,
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        };
        state.workflows.create(item.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(item)).unwrap();

        let exit = AgentExit { aid: 4, code: Some(2), signal: None, reason: ExitReason::Normal };
        wal.append(&state, &FactoryWalOp::WorkflowRecordExit { id: "wf-exit".into(), exit: Some(exit) })
            .unwrap();
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.workflows.get("wf-exit").unwrap().last_exit, Some(exit));

        wal.append(&state, &FactoryWalOp::WorkflowRecordExit { id: "wf-exit".into(), exit: None })
            .unwrap();
        let cleared = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(cleared.workflows.get("wf-exit").unwrap().last_exit, None, "None 用于重试时清除旧记录");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_replay_reports_records_rejected_by_current_validation() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-reject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        // 旧版本放行过的非法资产 ID：升级后重放必须被当前校验拒绝
        let bad = AssetRecord {
            id: "../evil".into(),
            kind: crate::assets::AssetKind::Component,
            name: "evil".into(),
            version: "1.0.0".into(),
            rel_path: "components/evil".into(),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: true,
            tags: vec![],
        };
        let op = FactoryWalOp::AssetRegister(bad);

        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&op).is_err(), "被当前校验拒绝的记录必须返回 Err");

        let wal = FactoryWal::new(snap_path.clone(), 100);
        std::fs::write(wal.wal_path(), format!("{}\n", serde_json::to_string(&op).unwrap())).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert!(
            recovered.assets.assets.get("../evil").is_none(),
            "被当前校验拒绝的记录不得进入状态"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// I-2 / n-7：WAL 重放臂的 `AssetRegister` 与 daemon 处理器走同一校验——该 ID 已有市场版本时
    /// 资产记录须声明属主空间且与之一致，且不得指向另一条资产记录已占用的共享目录；被拒的行按
    /// 既有重放语义跳过（打印行号、不进入状态）。
    #[test]
    fn wal_replay_skips_asset_registration_violating_component_ownership_or_aliasing() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-asset-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        let version = ComponentVersion {
            component_id: "comp-d".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            category: crate::market::ComponentCategory::Business,
            name: "构件 comp-d".into(),
            artifact_digest: "sha256:artifact-a".into(),
            interfaces: crate::dsl::DslInterfaces::default(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            properties: Vec::new(),
            entrypoint: Some("hook.sh".into()),
            dependencies: Vec::new(),
            license: None,
            source: None,
            quality: None,
            status: crate::market::VersionStatus::Draft,
            registered_by: "alice".into(),
            at_ms: 5_000,
            history: Vec::new(),
        };
        let asset = |id: &str, space: &str, rel_path: &str| AssetRecord {
            id: id.into(),
            kind: crate::assets::AssetKind::Component,
            name: id.into(),
            version: "1.0.0".into(),
            rel_path: rel_path.into(),
            source_line: "component".into(),
            space_id: space.into(),
            shared_verified: false,
            tags: vec![],
        };

        let mut snap = FactoryStateSnapshot::default();
        snap.market.register_version(&snap.assets, version.clone()).unwrap();

        // 另一空间：拒绝并点名属主与自称空间；记录不得进入状态
        let foreign = FactoryWalOp::AssetRegister(asset("comp-d", "proj-b", "components/comp-d"));
        let err = snap.apply(&foreign).unwrap_err();
        assert!(
            err.contains("comp-d") && err.contains("alpha") && err.contains("proj-a") && err.contains("proj-b"),
            "{err}"
        );
        assert!(snap.assets.assets.is_empty(), "被拒的记录不得进入状态");

        // 空空间：同样拒绝
        let blank = FactoryWalOp::AssetRegister(asset("comp-d", "", "components/comp-d"));
        assert!(snap.apply(&blank).is_err(), "已有市场版本时空空间必须被拒");
        assert!(snap.assets.assets.is_empty());

        // 属主空间自己：放行
        let own = FactoryWalOp::AssetRegister(asset("comp-d", "proj-a", "components/comp-d"));
        snap.apply(&own).unwrap();
        assert_eq!(snap.assets.assets["comp-d"].space_id, "proj-a");

        // 目录别名：另一条资产记录已占用同一共享目录 → 拒绝，点名冲突资产 ID
        let alias = FactoryWalOp::AssetRegister(asset("comp-d-alias", "proj-a", "components/comp-d"));
        let err = snap.apply(&alias).unwrap_err();
        assert!(err.contains("comp-d-alias") && err.contains("comp-d"), "{err}");
        assert!(snap.assets.assets.get("comp-d-alias").is_none());

        // 重放：被拒的行跳过，合法的行落账
        let wal = FactoryWal::new(snap_path.clone(), 100);
        let version_op = FactoryWalOp::MarketVersionRegister(version.clone());
        std::fs::write(
            wal.wal_path(),
            format!(
                "{}\n{}\n{}\n{}\n",
                serde_json::to_string(&version_op).unwrap(),
                serde_json::to_string(&foreign).unwrap(),
                serde_json::to_string(&own).unwrap(),
                serde_json::to_string(&alias).unwrap()
            ),
        )
        .unwrap();
        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert!(recovered.assets.assets.get("comp-d").is_some(), "合法行必须落账");
        assert!(recovered.assets.assets.get("comp-d-alias").is_none(), "被拒的行不得进入状态");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nested_historical_assets_survive_both_wal_orders_and_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-nested-assets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let make = |id: &str, path: &str| AssetRecord {
            id: id.into(), name: id.into(), kind: crate::assets::AssetKind::Component,
            rel_path: path.into(), version: "1.0.0".into(), space_id: "proj-a".into(),
            source_line: "component".into(), tags: vec![], shared_verified: false,
        };
        let a = make("parent", "components/a");
        let b = make("child", "components/a/sub");
        let mut old = FactoryStateSnapshot::default();
        old.assets.register(a.clone()).unwrap();
        old.assets.register(b.clone()).unwrap();
        let path = dir.join("old.json");
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let from_snapshot = FactoryWal::new(path, 100).load().unwrap();
        let wal = FactoryWal::new(dir.join("new.json"), 100);
        for records in [[&a, &b], [&b, &a]] {
            let rows = records.map(|r| serde_json::to_string(&FactoryWalOp::AssetRegister(r.clone())).unwrap());
            std::fs::write(wal.wal_path(), rows.join("\n")).unwrap();
            let replayed = wal.load().unwrap();
            assert_eq!(replayed.assets, from_snapshot.assets);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_returns_empty_state_when_snapshot_is_missing() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let recovered = FactoryWal::new(dir.join("factory.state.json"), 100)
            .load()
            .expect("快照不存在应视为空状态");
        assert!(recovered.spaces.list().is_empty());
        assert!(recovered.workflows.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_corrupt_or_unreadable_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        std::fs::write(&snap_path, "{\"spaces\":").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "解析失败必须是 SnapshotParse，得到 {err:?}");

        std::fs::write(&snap_path, "").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "空文件必须是 SnapshotParse，得到 {err:?}");

        std::fs::remove_file(&snap_path).unwrap();
        std::fs::create_dir(&snap_path).unwrap();
        let err = FactoryWal::new(snap_path, 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotRead { .. }), "读不出必须是 SnapshotRead，得到 {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lost_revocation_rows_report_the_physical_wal_line() {
        let dir = std::env::temp_dir().join(format!("rongos-revocation-loss-{}", new_compaction_id()));
        std::fs::create_dir(&dir).unwrap();
        let wal = FactoryWal::new(dir.join("state.json"), 100);
        let invalid = [
            r#"{"RevocationAdvance":{"organization":"alpha","space":"proj-a","principal":"alice","post":"dev","revoked_through":0}}"#,
            r#"  { "RevocationAdvance" : { "revoked_through": "invalid" }}"#,
            r#"{"RevocationAdvance":{"organization":"alpha"#,
            r#" { "ProvenanceSignerRevocation": { "action":"invalid" }}"#,
            r#"{"ProvenanceSignerRevocation":{"signer":"release"#,
            r##"#"RevocationAdvance":{"organization":"alpha","space":"proj-a","principal":"alice","post":"dev","revoked_through":1}}"##,
            r#"{"BrokenName":{"organization":"alpha","signer":"release","action":"revoke","reason":"lost","by":"qa","at_ms":12}}"#,
        ];
        for line in invalid {
            let input = format!("\n  \n{line}\n");
            std::fs::write(wal.wal_path(), &input).unwrap();
            match wal.load() {
                Err(WalLoadError::WalRead { source, .. }) => {
                    assert_eq!(source.kind(), std::io::ErrorKind::InvalidData);
                    assert!(source.to_string().contains("第 3 行"), "{source}");
                }
                _ => panic!("不得跳过撤销记录 {line}"),
            }
            assert_eq!(std::fs::read_to_string(wal.wal_path()).unwrap(), input);
        }
        for line in [r#"{"SpaceCreate":{"id":"ProvenanceSignerRevocation"#,
            r#"{"RevocationAdvanceOther":{"id":"RevocationAdvance"#,
            r#"{"SpaceCreate":{"body":{"organization":"alpha","space":"proj-a","principal":"alice","post":"dev","revoked_through":1}}}"#] {
            std::fs::write(wal.wal_path(), line).unwrap();
            assert!(wal.load().is_ok(), "普通坏行仍可跳过: {line}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn load_rejects_unreadable_wal_but_tolerates_corrupt_lines() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        let wal = FactoryWal::new(snap_path.clone(), 100);
        std::fs::create_dir(wal.wal_path()).unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::WalRead { .. }), "WAL 读不出必须是 WalRead，得到 {err:?}");
        std::fs::remove_dir(wal.wal_path()).unwrap();

        let mut state = FactoryStateSnapshot::default();
        let sp = Space {
            id: "dept-load".into(),
            name: "load".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"half").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-load").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_tolerates_a_tail_truncated_inside_a_multibyte_character() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-utf8".into(),
            name: "P1 部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 模拟 kill -9：尾行在多字节字符中间被截断（"部" 的 UTF-8 是 E9 83 A8，只留前两个字节）
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"dept-x\",\"name\":\"\xe9\x83").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100)
            .load()
            .expect("多字节截断的尾行按单行损坏跳过，不得拒绝启动");
        assert!(recovered.spaces.get("dept-utf8").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_a_line_with_invalid_utf8_inside_a_string() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-badutf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str, name: &str| Space {
            id: id.into(),
            name: name.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let good = mk("dept-good", "好");
        state.spaces.create(good.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(good)).unwrap();

        // 第二行结构完整，但 name 里的 "部"（E9 83 A8）被改坏成 E9 83 FF：
        // 整行不再是合法 UTF-8，必须跳过，不能带替换字符重放。
        let mut line = serde_json::to_string(&FactoryWalOp::SpaceCreate(mk("dept-bad", "部门")))
            .unwrap()
            .into_bytes();
        let pos = line.windows(3).position(|w| w == [0xE9, 0x83, 0xA8]).expect("序列化结果里应有“部”的 UTF-8");
        line[pos + 2] = 0xFF;
        line.push(b'\n');
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(&line).unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-good").is_some(), "损坏行之前的记录必须恢复");
        assert!(recovered.spaces.get("dept-bad").is_none(), "含非法 UTF-8 的行必须跳过");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn work_item(id: &str) -> WorkItem {
        WorkItem {
            id: id.into(),
            space_id: "s".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: "/w".into(),
            line: "main".into(),
            current_stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            author: String::new(),
            created_at_ms: 0,
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        }
    }

    #[test]
    fn compaction_marker_keeps_replay_from_duplicating_records() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let item = work_item("wf-compact");
        state.workflows.create(item.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(item)).unwrap();

        let art = ArtifactRef { name: "design".into(), path: "design.md".into(), kind: "doc".into() };
        let art_op = FactoryWalOp::WorkflowRecordArtifact {
            id: "wf-compact".into(),
            stage: Stage::ProjectMgmt,
            artifact: art,
        };
        state.apply(&art_op).unwrap();
        wal.append(&state, &art_op).unwrap();

        let event = StageEvent {
            stage: Stage::ProjectMgmt,
            action: "advance".into(),
            detail: "d".into(),
            ts_ms: 0,
        };
        let status_op = FactoryWalOp::WorkflowUpdateStatus {
            id: "wf-compact".into(),
            stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            event,
        };
        state.apply(&status_op).unwrap();
        wal.append(&state, &status_op).unwrap();

        // 压缩前先把 WAL 内容存下来；压缩后把“旧记录 + 标记行”写回去：
        // 等价于“标记已落盘、快照已 rename、WAL 还没来得及清空”时被 kill -9（规格 §5 崩溃表第 3 行）。
        // 标记行按规格的格式从快照里的 compaction_id 重建——compact 的公开接口不暴露它写下的那一行。
        let stale = std::fs::read(wal.wal_path()).unwrap();
        wal.compact(&state).unwrap();
        let snap_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snap_path).unwrap()).unwrap();
        let id = snap_json["compaction_id"].as_str().expect("压缩后的快照必须带 compaction_id");
        let mut crashed = stale;
        crashed.extend_from_slice(format!("{{\"__compacted__\":\"{id}\"}}\n").as_bytes());
        std::fs::write(wal.wal_path(), &crashed).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("标记命中时只重放标记之后的行");
        let w = recovered.workflows.get("wf-compact").unwrap();
        assert_eq!(w.artifacts.get("pm").map(Vec::len), Some(1), "产物不能重复");
        assert_eq!(w.history.len(), 1, "历史事件不能重复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_is_unaffected_when_the_wal_has_no_matching_marker() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-nomarker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let sp = mk("dept-a");
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();
        wal.compact(&state).unwrap(); // 快照带 compaction_id，WAL 被清空

        let sp2 = mk("dept-b");
        state.spaces.create(sp2.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp2)).unwrap(); // 清空后的新记录：WAL 里没有标记

        let recovered = FactoryWal::new(snap_path, 100).load().unwrap();
        assert!(recovered.spaces.get("dept-a").is_some());
        assert!(recovered.spaces.get("dept-b").is_some(), "没有标记时必须全部重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_reports_failure_when_the_wal_path_is_a_directory() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-append-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut wal = FactoryWal::new(dir.join("factory.state.json"), 100);
        std::fs::create_dir(wal.wal_path()).unwrap();
        let sp = Space {
            id: "dept-x".into(),
            name: "x".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        assert!(
            wal.append(&FactoryStateSnapshot::default(), &FactoryWalOp::SpaceCreate(sp)).is_err(),
            "WAL 写不进去时 append 必须返回 Err"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_reports_failure_when_the_wal_cannot_be_written() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-compact-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wal = FactoryWal::new(dir.join("factory.state.json"), 100);
        std::fs::create_dir(wal.wal_path()).unwrap(); // WAL 路径是目录：写标记必然失败
        assert!(wal.compact(&FactoryStateSnapshot::default()).is_err(), "压缩失败必须返回 Err");
        assert!(!dir.join("factory.state.json").exists(), "标记没写成功就不得替换快照");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_marker_is_on_disk_when_the_snapshot_step_fails() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-m".into(),
            name: "m".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 让步骤 2 失败：临时文件路径被一个目录占住（以写方式打开目录会失败）。
        // 规格 §5 的步骤顺序要求此时标记行已经在 WAL 里——这是整个幂等性的写入侧。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(wal.compact(&state).is_err(), "快照写不进去时 compact 必须返回 Err");
        assert!(!snap_path.exists(), "步骤 2 失败时不得留下快照");

        // 标记行是 WAL 的最后一行，id 非空。
        let bytes = std::fs::read(wal.wal_path()).unwrap();
        let last = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).last().unwrap();
        let marker: serde_json::Value = serde_json::from_slice(last).expect("最后一行必须是标记行");
        assert!(
            marker["__compacted__"].as_str().is_some_and(|id| !id.is_empty()),
            "标记行必须带非空 id"
        );

        // 旧快照没有 id：标记不匹配，全部重放（规格 §5 崩溃表第 2 行）。
        let recovered = FactoryWal::new(snap_path, 100).load().expect("标记不匹配时全部重放");
        assert!(recovered.spaces.get("dept-m").is_some(), "标记之前的记录必须重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_marker_with_a_different_id_does_not_stop_replay() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-othermarker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let a = mk("dept-a");
        state.spaces.create(a.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(a)).unwrap();
        wal.compact(&state).unwrap(); // 快照带 compaction_id = X，WAL 清空

        // WAL 里出现一条 id 不同的标记行，前面和后面各有一条记录（规格 §5 崩溃表第 2 行的形状）：
        // 快照的 id 在 WAL 里找不到匹配标记，必须全部重放——标记之前的记录不能丢。
        let mut content = Vec::new();
        for id in ["dept-b", "dept-c"] {
            content.extend_from_slice(
                serde_json::to_string(&FactoryWalOp::SpaceCreate(mk(id))).unwrap().as_bytes(),
            );
            content.push(b'\n');
            if id == "dept-b" {
                content.extend_from_slice(b"{\"__compacted__\":\"1999-1-0\"}\n");
            }
        }
        std::fs::write(wal.wal_path(), &content).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("id 不匹配的标记不得让加载失败");
        assert!(recovered.spaces.get("dept-a").is_some(), "快照里的记录必须在");
        assert!(recovered.spaces.get("dept-b").is_some(), "标记之前的记录必须重放");
        assert!(recovered.spaces.get("dept-c").is_some(), "标记之后的记录必须重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_marker_and_snapshot_carry_the_same_id() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-sameid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        // 快照路径被一个目录占住：步骤 2 的 rename 必然失败，带 compaction_id 的临时文件留在原地。
        std::fs::create_dir_all(&snap_path).unwrap();
        let wal = FactoryWal::new(snap_path.clone(), 100);

        assert!(wal.compact(&FactoryStateSnapshot::default()).is_err(), "rename 失败时 compact 必须返回 Err");

        // 临时文件里是带 compaction_id 的快照，WAL 最后一行是标记行：两者必须是同一个 id。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        let tmp_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&tmp).unwrap()).unwrap();
        let bytes = std::fs::read(wal.wal_path()).unwrap();
        let last = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).last().unwrap();
        let marker: serde_json::Value = serde_json::from_slice(last).expect("最后一行必须是标记行");
        let snap_id = tmp_json["compaction_id"].as_str().expect("快照必须带 compaction_id");
        assert!(!snap_id.is_empty(), "快照的 compaction_id 不得为空");
        assert_eq!(marker["__compacted__"].as_str(), Some(snap_id), "标记行与快照必须带同一个 id");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tool_grant_records_replay_and_are_validated() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let state = FactoryStateSnapshot::default();

        wal.append(&state, &FactoryWalOp::ToolGrant { dispatch_receipt: None, context: None, aid: 7, slots: vec!["kb.docs".into()], workspace: PathBuf::from("/w/7") }).unwrap();
        wal.append(&state, &FactoryWalOp::ToolGrant { dispatch_receipt: None, context: None, aid: 8, slots: vec![], workspace: PathBuf::from("/w/8") }).unwrap();
        wal.append(&state, &FactoryWalOp::ToolRevoke { aid: 7 }).unwrap();
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().unwrap();
        assert!(recovered.tool_grants.get(&7).is_none(), "撤销后不得残留");
        assert_eq!(recovered.tool_grants.get(&8).unwrap().workspace, PathBuf::from("/w/8"));

        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&FactoryWalOp::ToolGrant { dispatch_receipt: None, context: None, aid: 0, slots: vec![], workspace: PathBuf::from("/w") }).is_err());
        assert!(snap.apply(&FactoryWalOp::ToolGrant { dispatch_receipt: None, context: None, aid: 1, slots: vec!["".into()], workspace: PathBuf::from("/w") }).is_err());
        assert!(snap.apply(&FactoryWalOp::ToolGrant { dispatch_receipt: None, context: None, aid: 1, slots: vec![], workspace: PathBuf::from("relative") }).is_err());
        assert!(snap.tool_grants.is_empty(), "被拒绝的授权不得进入状态");

        // 旧快照（没有 tool_grants / compaction_id）必须可读：写到一个没有 WAL 的新路径上，
        // 否则上面留下的 WAL 会被重放进来。
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("tool_grants");
        v.as_object_mut().unwrap().remove("compaction_id");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.tool_grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_compacts_after_writing_with_the_op_in_the_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 3);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        // 约定：传给 append 的 state 已经包含本次的 op（先改内存，再落盘）。
        for id in ["dept-a", "dept-b", "dept-c"] {
            let op = FactoryWalOp::SpaceCreate(mk(id));
            state.apply(&op).unwrap();
            wal.append(&state, &op).unwrap();
        }

        // 第三次追加写完 dept-c 后 WAL 已有 3 行 → 压缩：快照含三条，WAL 清空。
        let snap_text = std::fs::read_to_string(&snap_path).expect("压缩必须写出快照");
        for id in ["dept-a", "dept-b", "dept-c"] {
            assert!(snap_text.contains(id), "快照必须含触发压缩的那条记录: {id}");
        }
        let wal_text = std::fs::read_to_string(wal.wal_path()).unwrap();
        assert!(wal_text.is_empty(), "压缩后 WAL 必须清空");

        let recovered = FactoryWal::new(snap_path, 3).load().expect("加载应成功");
        for id in ["dept-a", "dept-b", "dept-c"] {
            assert!(recovered.spaces.get(id).is_some(), "{id} 重启后必须仍在");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_does_not_duplicate_a_pushed_record_on_replay() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 1);
        let mut state = FactoryStateSnapshot::default();

        state.workflows.create(work_item("wf-push")).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(work_item("wf-push"))).unwrap();

        let event = StageEvent { stage: Stage::ProjectMgmt, action: "advance".into(), detail: "d".into(), ts_ms: 0 };
        let op = FactoryWalOp::WorkflowUpdateStatus {
            id: "wf-push".into(),
            stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            event,
        };
        state.apply(&op).unwrap(); // 先改内存
        wal.append(&state, &op).unwrap(); // 再落盘：写完这条后达到阈值 → 压缩（快照含这条，WAL 清空）

        let recovered = FactoryWal::new(snap_path, 1).load().expect("加载应成功");
        let item = recovered.workflows.get("wf-push").unwrap();
        assert_eq!(item.history.len(), 1, "压缩后的重放不得把同一条记录再追加一遍");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_reports_compaction_failure_with_the_op_on_disk() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-order-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 2);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let first = FactoryWalOp::SpaceCreate(mk("dept-a"));
        state.apply(&first).unwrap();
        wal.append(&state, &first).unwrap();

        // 让压缩的快照步骤失败：临时文件路径被一个目录占住。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let second = FactoryWalOp::SpaceCreate(mk("dept-b"));
        state.apply(&second).unwrap();
        assert!(wal.append(&state, &second).is_err(), "压缩失败时 append 必须返回 Err");

        // 规格 §5 崩溃表第 2 行：旧快照 + WAL（两条记录 + 标记行）→ 全部重放，两条都在。
        let wal_text = std::fs::read_to_string(wal.wal_path()).unwrap();
        assert!(wal_text.contains("dept-a") && wal_text.contains("dept-b"), "记录已落盘，压缩失败不得回滚: {wal_text}");
        let recovered = FactoryWal::new(snap_path, 2).load().expect("加载应成功");
        assert!(recovered.spaces.get("dept-a").is_some());
        assert!(recovered.spaces.get("dept-b").is_some(), "已写进 WAL 的记录重启后必须仍在");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_torn_tail_does_not_swallow_the_next_appended_op() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-torn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);

        // 上次崩溃留下的半行标记（没有换行符）
        std::fs::write(wal.wal_path(), b"{\"__compacted__\":\"1999-1-0\",\"tor").unwrap();

        let sp = Space {
            id: "dept-after".into(),
            name: "after".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let op = FactoryWalOp::SpaceCreate(sp);
        let mut state = FactoryStateSnapshot::default();
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("半行不拒绝启动");
        assert!(recovered.spaces.get("dept-after").is_some(), "半行之后的记录不得被粘住吞掉");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn budget_space(id: &str, parent: Option<&str>, kind: SpaceKind) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: parent.map(Into::into),
            kind,
            quota: Quota { tokens: 50_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    #[test]
    fn budget_set_replay_sets_and_clears_the_pool() {
        let mut snap = FactoryStateSnapshot::default();
        snap.spaces.create(budget_space("dept-a", None, SpaceKind::Department)).unwrap();
        snap.spaces.create(budget_space("proj-a", Some("dept-a"), SpaceKind::Project)).unwrap();

        snap.apply(&FactoryWalOp::BudgetSet { space_id: "dept-a".into(), token_budget: 50_000 }).unwrap();
        assert_eq!(snap.budgets.pool("dept-a"), Some(50_000));
        snap.apply(&FactoryWalOp::BudgetSet { space_id: "dept-a".into(), token_budget: 0 }).unwrap();
        assert_eq!(snap.budgets.pool("dept-a"), None);

        // 被当前校验拒绝的记录不进状态
        assert!(snap.apply(&FactoryWalOp::BudgetSet { space_id: "nope".into(), token_budget: 1 }).is_err());
        assert!(snap.apply(&FactoryWalOp::BudgetSet { space_id: "proj-a".into(), token_budget: 1 }).is_err());
        assert_eq!(snap.budgets.pool("proj-a"), None);
    }

    #[test]
    fn archiving_a_space_keeps_its_department_in_the_budget_store() {
        let mut snap = FactoryStateSnapshot::default();
        snap.spaces.create(budget_space("dept-a", None, SpaceKind::Department)).unwrap();
        snap.spaces.create(budget_space("proj-a", Some("dept-a"), SpaceKind::Project)).unwrap();
        snap.spaces.create(budget_space("rel-a", Some("proj-a"), SpaceKind::Release)).unwrap();

        snap.apply(&FactoryWalOp::SpaceArchive { space_id: "rel-a".into() }).unwrap();
        assert!(snap.spaces.get("rel-a").is_none());
        assert_eq!(snap.budgets.archived_department("rel-a"), Some("dept-a"));
    }

    #[test]
    fn a_snapshot_without_budgets_loads_as_empty() {
        let mut value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(value.get("budgets").is_some(), "快照必须序列化 budgets");
        value.as_object_mut().unwrap().remove("budgets");
        let snap: FactoryStateSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(snap.budgets, crate::budget::BudgetStore::default());
    }

    #[test]
    fn budget_set_survives_a_wal_round_trip() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 32);
        let mut state = FactoryStateSnapshot::default();
        state.spaces.create(budget_space("dept-a", None, SpaceKind::Department)).unwrap();
        state.budgets.set("dept-a", 50_000);
        wal.append(&state, &FactoryWalOp::SpaceCreate(budget_space("dept-a", None, SpaceKind::Department)))
            .unwrap();
        wal.append(&state, &FactoryWalOp::BudgetSet { space_id: "dept-a".into(), token_budget: 50_000 }).unwrap();

        // 路径一：WAL 重放（生产 factoryd 的 compact_every = 32，两条记录不会触发压缩）
        let replayed = FactoryWal::new(snap_path.clone(), 32).load().expect("加载应成功");
        assert_eq!(replayed.budgets.pool("dept-a"), Some(50_000));

        // 路径二：压缩后的快照（此时 WAL 已被清空，budgets 只能来自快照）
        wal.compact(&state).unwrap();
        assert!(snap_path.is_file(), "压缩必须写出快照");
        let recovered = FactoryWal::new(snap_path, 32).load().expect("加载应成功");
        assert_eq!(recovered.budgets.pool("dept-a"), Some(50_000));
    }

    #[test]
    fn countersign_and_revocation_records_replay_and_validate() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-governance-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let record = CountersignRecord {
            principal: "carol".into(),
            post: "qa".into(),
            space_id: "proj-a".into(),
            object: "wf-a".into(),
            ts_ms: 10,
        };
        let op = FactoryWalOp::CountersignAppend(record.clone());
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        let advance = |version| FactoryWalOp::RevocationAdvance {
            organization: "alpha".into(),
            space: "proj-a".into(),
            principal: "alice".into(),
            post: "qa".into(),
            revoked_through: version,
        };
        let high = advance(2);
        state.apply(&high).unwrap();
        wal.append(&state, &high).unwrap();
        // 低版本重放不得回退水位（撤销优先）
        let low = advance(1);
        state.apply(&low).unwrap();
        wal.append(&state, &low).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(recovered.countersigns.entries(), &[record]);
        let key = crate::revocation::RevocationKey {
            organization: "alpha".into(),
            space: "proj-a".into(),
            principal: "alice".into(),
            post: "qa".into(),
        };
        assert_eq!(recovered.revocations.revoked_through(&key), 2, "低版本记录不得回退撤销水位");

        // 被当前校验拒绝的记录不进状态
        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&FactoryWalOp::CountersignAppend(CountersignRecord {
            principal: "carol".into(),
            post: "QA".into(),
            space_id: "proj-a".into(),
            object: "wf-a".into(),
            ts_ms: 1,
        })).is_err(), "非精确 qa 拼写必须被拒");
        assert!(snap.apply(&advance(0)).is_err());
        assert!(snap.apply(&FactoryWalOp::RevocationAdvance {
            organization: "Alpha".into(),
            space: "proj-a".into(),
            principal: "alice".into(),
            post: "qa".into(),
            revoked_through: 1,
        }).is_err());
        assert!(snap.countersigns.entries().is_empty());
        assert!(snap.revocations.entries().is_empty());

        // 旧快照（没有 countersigns / revocations）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("countersigns");
        v.as_object_mut().unwrap().remove("revocations");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.countersigns.entries().is_empty());
        assert!(old.revocations.entries().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_records_replay_and_are_validated_on_the_wal_path() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-template-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let good = WorkflowTemplate {
            id: "line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                TemplateNodeDef {
                    step_id: "a".into(),
                    name: "步骤 a".into(),
                    required_predecessors: vec![],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
                TemplateNodeDef {
                    step_id: "b".into(),
                    name: "步骤 b".into(),
                    required_predecessors: vec!["a".into()],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
            ],
            edges: vec![TemplateEdge { from: "a".into(), to: "b".into() }],
        };
        let op = FactoryWalOp::TemplateRegister(good.clone());
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        // 同 ID 新版本共存：第二条记录重放后两个版本都在
        let v2 = WorkflowTemplate { version: "2.0.0".into(), nodes: vec![good.nodes[0].clone()], edges: vec![], ..good.clone() };
        let op2 = FactoryWalOp::TemplateRegister(v2);
        state.apply(&op2).unwrap();
        wal.append(&state, &op2).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(recovered.templates.get("line", "1.0.0"), Some(&good));
        assert!(recovered.templates.get("line", "2.0.0").is_some(), "同 ID 多版本共存");
        assert_eq!(recovered.templates.versions_of("line").len(), 2);

        // 悬空边记录被当前校验拒绝：不进状态，重放跳过
        let dangling = WorkflowTemplate { edges: vec![TemplateEdge { from: "a".into(), to: "ghost".into() }], ..good.clone() };
        let bad = FactoryWalOp::TemplateRegister(dangling);
        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&bad).is_err(), "被当前校验拒绝的模板必须返回 Err");
        assert!(snap.templates.list().is_empty(), "被拒绝的模板不得进入状态");

        // 旧快照（没有 templates）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(v.get("templates").is_some(), "快照必须序列化 templates");
        v.as_object_mut().unwrap().remove("templates");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.templates.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn template_instance_records_replay_and_validate() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-tplinst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let tpl = WorkflowTemplate {
            id: "gate".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                TemplateNodeDef {
                    step_id: "start".into(),
                    name: "开始".into(),
                    required_predecessors: vec![],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
                TemplateNodeDef {
                    step_id: "review".into(),
                    name: "审批".into(),
                    required_predecessors: vec!["start".into()],
                    requires_approval: true,
                    timeout_ms: Some(1),
                    compensation_step: Some("rollback".into()),
                    max_attempts: Some(2),
                    role: None,
                },
                TemplateNodeDef {
                    step_id: "rollback".into(),
                    name: "回滚".into(),
                    required_predecessors: vec![],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
            ],
            edges: vec![TemplateEdge { from: "start".into(), to: "review".into() }],
        };
        state.apply(&FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();
        wal.append(&state, &FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();

        // 创建实例：重放路径与 live 路径同一校验
        let mut inst = TemplateInstance::start(tpl.clone(), "inst-1", "alice", 1_000).unwrap();
        let op = FactoryWalOp::TemplateInstanceStart(inst.clone());
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        // 推进一次并落状态更新
        inst.complete_node("start", 1_100, "driver").unwrap();
        let op = FactoryWalOp::TemplateInstanceState(inst.clone());
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        let back = recovered.template_instances.get("inst-1").expect("实例必须恢复");
        assert_eq!(back, &inst, "重放后的实例与落盘前一致");
        assert_eq!(back.author, "alice");
        assert!(back.audits.is_empty(), "入口推进不产生审计");

        // 重复创建同 ID 实例：拒绝
        let mut again = inst.clone();
        again.completed_at_ms = None;
        let dup = FactoryWalOp::TemplateInstanceStart(again);
        assert!(state.apply(&dup).is_err(), "重复创建实例必须被拒");

        // 不存在实例的状态更新：拒绝
        let mut orphan = inst.clone();
        orphan.instance_id = "ghost".into();
        assert!(state.apply(&FactoryWalOp::TemplateInstanceState(orphan)).is_err());

        // 结构不自洽的实例（节点表缺步骤）：拒绝且不进状态
        let mut broken = inst.clone();
        broken.nodes.remove("rollback");
        assert!(state.apply(&FactoryWalOp::TemplateInstanceState(broken)).is_err());
        assert_eq!(state.template_instances.len(), 1);
        assert!(state.template_instances.get("inst-1").is_some());

        // 旧快照（没有 template_instances）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("template_instances");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.template_instances.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn workflow_event_commit_replays_and_rejects_half_states() {
        use crate::workflow_event::WorkflowEvent;
        let dir = std::env::temp_dir().join(format!("rongos-fwal-evt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let tpl = WorkflowTemplate {
            id: "line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                TemplateNodeDef {
                    step_id: "a".into(),
                    name: "步骤 a".into(),
                    required_predecessors: vec![],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
                TemplateNodeDef {
                    step_id: "b".into(),
                    name: "步骤 b".into(),
                    required_predecessors: vec!["a".into()],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
            ],
            edges: vec![TemplateEdge { from: "a".into(), to: "b".into() }],
        };
        state.apply(&FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();
        wal.append(&state, &FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();
        let inst = TemplateInstance::start(tpl, "inst-1", "alice", 1_000).unwrap();
        state.apply(&FactoryWalOp::TemplateInstanceStart(inst.clone())).unwrap();
        wal.append(&state, &FactoryWalOp::TemplateInstanceStart(inst.clone())).unwrap();

        // 一次 WAL 事务：a 的完成（业务结果）与其事件（待发事件）同条落盘
        let mut advanced = inst.clone();
        advanced.complete_node("a", 1_100, "driver").unwrap();
        let evt = WorkflowEvent::new(
            "alpha",
            "proj-a",
            "inst-1",
            "a",
            1,
            "artifact-a-v1",
            "evt-a-1",
            None,
        )
        .unwrap();
        let op = FactoryWalOp::WorkflowEventCommit { instance: advanced.clone(), event: evt.clone() };
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();
        assert_eq!(state.events.len(), 1, "事件与业务结果一起进状态");
        assert_eq!(state.template_instances.get("inst-1").unwrap().nodes["a"].attempt, 1);

        // 半边被拒的中间态一：同幂等键异文（digest-conflict）——实例与事件日志都不动
        let mut tampered = advanced.clone();
        tampered.nodes.get_mut("b").unwrap().attempt = 0; // 无关字段，隔离实例侧变更
        let foreign = WorkflowEvent::new(
            "alpha",
            "proj-a",
            "inst-1",
            "a",
            1,
            "artifact-a-TAMPERED",
            "evt-a-2",
            None,
        )
        .unwrap();
        let bad = FactoryWalOp::WorkflowEventCommit { instance: tampered, event: foreign };
        assert!(state.apply(&bad).is_err(), "同键异文必须整条拒绝");
        assert_eq!(state.events.len(), 1, "被拒的事件不得进日志");
        assert_eq!(state.template_instances.get("inst-1").unwrap().nodes["b"].attempt, 1);

        // 半边被拒的中间态二：实例不存在——事件不得单独进日志
        let mut orphan_inst = advanced.clone();
        orphan_inst.instance_id = "ghost".into();
        let orphan_evt = WorkflowEvent::new(
            "alpha",
            "proj-a",
            "ghost",
            "a",
            1,
            "artifact-x",
            "evt-ghost",
            None,
        )
        .unwrap();
        assert!(
            state.apply(&FactoryWalOp::WorkflowEventCommit { instance: orphan_inst, event: orphan_evt }).is_err()
        );
        assert_eq!(state.events.len(), 1, "实例不存在时事件不得落日志");

        // 重放记录（同键同摘要）不进日志：daemon 不写重放记录，防御性拒绝
        let replayed = WorkflowEvent::new(
            "alpha",
            "proj-a",
            "inst-1",
            "a",
            1,
            "artifact-a-v1",
            "evt-a-1-replayed",
            None,
        )
        .unwrap();
        assert!(state.apply(&FactoryWalOp::WorkflowEventCommit { instance: advanced.clone(), event: replayed }).is_err());

        // WAL 重放：重启后事件日志与实例一并恢复，因果链可用（b 的事件以 a 为前驱）
        let mut b_done = advanced.clone();
        b_done.complete_node("b", 1_200, "driver").unwrap();
        let evt_b = WorkflowEvent::new(
            "alpha",
            "proj-a",
            "inst-1",
            "b",
            1,
            "artifact-b-v1",
            "evt-b-1",
            Some("evt-a-1"),
        )
        .unwrap();
        let op_b = FactoryWalOp::WorkflowEventCommit { instance: b_done.clone(), event: evt_b };
        state.apply(&op_b).unwrap();
        wal.append(&state, &op_b).unwrap();

        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.events.len(), 2, "事件日志必须随 WAL 重放恢复");
        assert_eq!(recovered.events.seq_of("evt-a-1"), Some(1));
        assert_eq!(recovered.events.seq_of("evt-b-1"), Some(2));
        assert_eq!(
            recovered.template_instances.get("inst-1").unwrap().nodes["b"].status,
            crate::workflow_template::TemplateNodeStatus::Completed
        );

        // 压缩后的快照同样带事件日志
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.events.len(), 2, "压缩快照必须带事件日志");

        // 旧快照（没有 events）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(v.get("events").is_some(), "快照必须序列化 events");
        v.as_object_mut().unwrap().remove("events");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.events.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 07.3 订阅游标确认：WAL 落盘与重放走 `WorkflowEventLog::confirm` 同一校验，
    /// 重放后裁剪结果与 live 一致（确定性）；非法游标（超最新序号/回退）拒绝。
    #[test]
    fn event_cursor_confirm_replays_and_prunes_identically() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-cursor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        // 两条事件（最小链形模板 a → b：引擎推进后事件同事务落盘）
        let tpl = WorkflowTemplate {
            id: "line".into(),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes: vec![
                TemplateNodeDef {
                    step_id: "a".into(),
                    name: "步骤 a".into(),
                    required_predecessors: vec![],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
                TemplateNodeDef {
                    step_id: "b".into(),
                    name: "步骤 b".into(),
                    required_predecessors: vec!["a".into()],
                    requires_approval: false,
                    timeout_ms: None,
                    compensation_step: None,
                    max_attempts: None,
                    role: None,
                },
            ],
            edges: vec![TemplateEdge { from: "a".into(), to: "b".into() }],
        };
        state.apply(&FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();
        wal.append(&state, &FactoryWalOp::TemplateRegister(tpl.clone())).unwrap();
        let inst = TemplateInstance::start(tpl, "inst-1", "alice", 1_000).unwrap();
        state.apply(&FactoryWalOp::TemplateInstanceStart(inst.clone())).unwrap();
        wal.append(&state, &FactoryWalOp::TemplateInstanceStart(inst.clone())).unwrap();
        let mut done_a = inst.clone();
        done_a.complete_node("a", 1_100, "driver").unwrap();
        let evt_a = WorkflowEvent::new("alpha", "proj-a", "inst-1", "a", 1, "v1", "evt-a-1", None).unwrap();
        let op_a = FactoryWalOp::WorkflowEventCommit { instance: done_a.clone(), event: evt_a };
        state.apply(&op_a).unwrap();
        wal.append(&state, &op_a).unwrap();
        let mut done_b = done_a.clone();
        done_b.complete_node("b", 1_200, "driver").unwrap();
        let evt_b =
            WorkflowEvent::new("alpha", "proj-a", "inst-1", "b", 1, "v2", "evt-b-1", Some("evt-a-1")).unwrap();
        let op_b = FactoryWalOp::WorkflowEventCommit { instance: done_b, event: evt_b };
        state.apply(&op_b).unwrap();
        wal.append(&state, &op_b).unwrap();
        assert_eq!(state.events.committed(), 2);

        // 非法游标拒绝：超最新序号 / 非法订阅者标识
        assert!(state.apply(&FactoryWalOp::EventCursorConfirm { subscriber: "sub".into(), cursor: 3 }).is_err());
        assert!(state.apply(&FactoryWalOp::EventCursorConfirm { subscriber: "Bad Sub".into(), cursor: 1 }).is_err());

        // 确认到 1：水位 1，首条裁剪
        let op = FactoryWalOp::EventCursorConfirm { subscriber: "sub".into(), cursor: 1 };
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();
        assert_eq!(state.events.watermark(), 1);
        assert_eq!(state.events.len(), 1);

        // 重放（重启）：水位与裁剪结果一致；游标回退被拒
        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(recovered.events.watermark(), 1, "水位随 WAL 重放恢复");
        assert_eq!(recovered.events.len(), 1, "已确认事件重放后仍裁剪（确定性）");
        assert_eq!(recovered.events.committed(), 2);
        assert_eq!(recovered.events.subscriber_cursor("sub"), Some(1));
        let mut replayed_state = recovered;
        assert!(replayed_state
            .apply(&FactoryWalOp::EventCursorConfirm { subscriber: "sub".into(), cursor: 0 })
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 06.1 需求工作台：WAL 落盘与重放走同一套校验——导入、条目确认、报告提交/
    /// 驳回重做重启后一致；被当前校验拒绝的记录（重复导入、重复确认、重放报告、
    /// 驳回无在档报告的槽）不进状态；旧快照（没有 requirements）必须可读。
    #[test]
    fn requirement_records_replay_and_are_validated_on_the_wal_path() {
        use crate::requirements::{
            build_requirement_set, detect_findings, import_digest, report_digest, ImportAdmission,
            ItemPlan, ReportRecord, ReportState,
        };
        let dir = std::env::temp_dir().join(format!("rongos-fwal-req-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let plans = [
            ItemPlan { acceptance: vec!["网关必须记录审计日志".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
            ItemPlan { acceptance: vec!["审计留存 180 天".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: 3 },
        ];
        let record = build_requirement_set(
            "alpha",
            "proj-a",
            "req-a",
            1,
            "src-1",
            "p3#7",
            "1. 网关必须记录审计日志\n2. 审计留存 180 天",
            &plans,
            "alice",
            1_000,
        )
        .unwrap();
        let digest = import_digest(
            "alpha", "proj-a", "req-a", 1, "src-1", "p3#7",
            "1. 网关必须记录审计日志\n2. 审计留存 180 天", &plans,
        );
        assert_eq!(record.import_digest, digest);

        let op = FactoryWalOp::RequirementImport(record.clone());
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();

        // 条目确认（确认人入档）
        let confirm = FactoryWalOp::RequirementItemConfirm {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            item_id: "req-a-0001".into(),
            by: "alice".into(),
            at_ms: 1_100,
        };
        state.apply(&confirm).unwrap();
        wal.append(&state, &confirm).unwrap();

        // 治理专家报告（尝试号 1）：检测结果由服务端确定性推导
        let findings = detect_findings(&record.items);
        assert!(findings.is_empty(), "该条目集无重复/冲突: {findings:?}");
        let gov_digest = report_digest(
            crate::compliance::ReqSpecialist::Governance, "alpha", "req-a", 1, 1, "治理通过", None,
        );
        let gov = FactoryWalOp::RequirementReportSubmit {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            specialist: crate::compliance::ReqSpecialist::Governance,
            record: ReportRecord {
                attempt: 1,
                digest: gov_digest,
                aid: 11,
                summary: "治理通过".into(),
                failure: None,
                findings: findings.clone(),
            },
        };
        state.apply(&gov).unwrap();
        wal.append(&state, &gov).unwrap();

        // 驳回治理报告（裁决人 carol）：仅该槽尝试号递增
        let reject = FactoryWalOp::RequirementReportReject {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            specialist: crate::compliance::ReqSpecialist::Governance,
            adjudicator: "carol".into(),
            reason: "检测口径需复核".into(),
            at_ms: 1_200,
        };
        state.apply(&reject).unwrap();
        wal.append(&state, &reject).unwrap();

        // 治理槽以尝试号 2 重做 + 文档专家显式失败记录
        let gov2 = FactoryWalOp::RequirementReportSubmit {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            specialist: crate::compliance::ReqSpecialist::Governance,
            record: ReportRecord {
                attempt: 2,
                digest: report_digest(
                    crate::compliance::ReqSpecialist::Governance, "alpha", "req-a", 1, 2, "治理复审通过", None,
                ),
                aid: 15,
                summary: "治理复审通过".into(),
                failure: None,
                findings: findings.clone(),
            },
        };
        state.apply(&gov2).unwrap();
        wal.append(&state, &gov2).unwrap();
        let doc_fail = FactoryWalOp::RequirementReportSubmit {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            specialist: crate::compliance::ReqSpecialist::Doc,
            record: ReportRecord {
                attempt: 1,
                digest: report_digest(
                    crate::compliance::ReqSpecialist::Doc, "alpha", "req-a", 1, 1, "上游超时", Some("模型供给超时"),
                ),
                aid: 12,
                summary: "上游超时".into(),
                failure: Some("模型供给超时".into()),
                findings: Vec::new(),
            },
        };
        state.apply(&doc_fail).unwrap();
        wal.append(&state, &doc_fail).unwrap();

        // 重放（重启）：需求集、条目确认、报告槽与驳回历史全部一致
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.requirements, state.requirements, "WAL 重放后需求集状态一致");
        let back = recovered.requirements.get("alpha", "req-a", 1).expect("需求集必须恢复");
        assert_eq!(back.items[0].confirmed.as_ref().map(|c| (c.by.as_str(), c.at_ms)), Some(("alice", 1_100)));
        assert!(back.items[1].confirmed.is_none());
        let gov_slot = &back.reports[0];
        assert!(matches!(&gov_slot.state, ReportState::Recorded(r) if r.attempt == 2 && r.aid == 15));
        assert_eq!(gov_slot.rejected.len(), 1);
        assert_eq!(gov_slot.rejected[0].adjudicator, "carol");
        assert!(matches!(&back.reports[1].state, ReportState::Recorded(r) if r.failure.is_some() && r.attempt == 1));
        assert_eq!(back.reports[2].state, ReportState::Pending);

        // 导入行只能创建待确认条目，不能偷带确认代替逐条确认日志。
        let mut forged = record.clone();
        forged.items[0].confirmed = back.items[0].confirmed.clone();
        let mut empty = FactoryStateSnapshot::default();
        assert!(empty.apply(&FactoryWalOp::RequirementImport(forged)).is_err());
        assert!(empty.requirements.sets.is_empty());

        // 压缩后的快照同样带需求集状态
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.requirements, state.requirements);

        // 被当前校验拒绝的记录不进状态：重复导入、重复确认、重放报告、驳回无在档报告的槽
        assert!(state.apply(&FactoryWalOp::RequirementImport(record.clone())).is_err());
        assert!(state.apply(&confirm).is_err());
        assert!(state.apply(&gov2).is_err(), "重放记录（同键同摘要）不得再落槽");
        assert!(state.apply(&FactoryWalOp::RequirementReportReject {
            organization: "alpha".into(),
            set_id: "req-a".into(),
            rev: 1,
            specialist: crate::compliance::ReqSpecialist::Planner,
            adjudicator: "carol".into(),
            reason: "无在档报告".into(),
            at_ms: 1,
        })
        .is_err());
        assert_eq!(state.requirements.get("alpha", "req-a", 1).unwrap().reports[2].state, ReportState::Pending);

        // 幂等判定面（不落 WAL）：同键同摘要回放、异文冲突、换源拒绝
        let view = &state.requirements;
        assert_eq!(
            view.admit_import("alpha", "req-a", "proj-a", "src-1", 1, &digest).unwrap(),
            ImportAdmission::Replayed
        );
        let mut tampered_plans = plans.clone();
        tampered_plans[0].capacity = 9;
        let tampered = import_digest(
            "alpha", "proj-a", "req-a", 1, "src-1", "p3#7",
            "1. 网关必须记录审计日志\n2. 审计留存 180 天", &tampered_plans,
        );
        assert!(matches!(
            view.admit_import("alpha", "req-a", "proj-a", "src-1", 1, &tampered).unwrap(),
            ImportAdmission::Conflict { .. }
        ));
        assert!(view.admit_import("alpha", "req-a", "proj-a", "src-2", 1, &digest).is_err(), "换源同键拒绝");
        // 版本回退拒绝：已有 rev 1 时导入 rev 0（更低）不是回放也不是新版本
        assert!(view.admit_import("alpha", "req-a", "proj-a", "src-1", 0, &digest).is_err(), "版本回退拒绝");

        // 旧快照（没有 requirements）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(v.get("requirements").is_some(), "快照必须序列化 requirements");
        v.as_object_mut().unwrap().remove("requirements");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.requirements.sets.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 06.2 需求工作台：WAL 落盘与重放走同一套校验——裁决、冻结、里程碑装包/
    /// 回池、草案生成/签发、版本计划与派发更新重启后一致；被当前校验拒绝的记录
    /// （重复冻结、重复排期、缺项签发、未知派发项）不进状态；旧快照（没有 plans）
    /// 必须可读。
    #[test]
    fn requirement_planning_records_replay_and_are_validated_on_the_wal_path() {
        use crate::planning::{DispatchAction, DraftSection, PlanStore};
        use crate::requirements::{
            build_requirement_set, report_digest, AdjudicationOutcome, ItemPlan, ReportRecord,
            SPECIALIST_ORDER,
        };
        let dir = std::env::temp_dir().join(format!("rongos-fwal-reqplan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        // 四条获准条目 + 一对必须/禁止冲突（第 5 条与第 3 条）
        let plans_meta = [
            ItemPlan { acceptance: vec!["离线推理可验证".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
            ItemPlan { acceptance: vec!["审计留存可验证".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: 3 },
            ItemPlan { acceptance: vec!["网关必须记录审计日志".into()], owner: "erin".into(), iteration: "iter-2".into(), capacity: 1 },
            ItemPlan { acceptance: vec!["断网后可用".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
            ItemPlan { acceptance: vec!["网关禁止记录审计日志".into()], owner: "dave".into(), iteration: "iter-2".into(), capacity: 1 },
        ];
        let record = build_requirement_set(
            "alpha",
            "proj-a",
            "req-p",
            1,
            "src-1",
            "p3#7",
            "1. 支持离线推理\n2. 审计日志留存 180 天\n3. 网关审计策略甲\n4. 断网运行\n5. 网关审计策略乙",
            &plans_meta,
            "alice",
            1_000,
        )
        .unwrap();
        let import = FactoryWalOp::RequirementImport(record.clone());
        state.apply(&import).unwrap();
        wal.append(&state, &import).unwrap();

        // 三份报告（治理含服务端推导的发现——一对冲突）
        let findings = crate::requirements::detect_findings(&record.items);
        assert_eq!(findings.len(), 1, "{findings:?}");
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let op = FactoryWalOp::RequirementReportSubmit {
                organization: "alpha".into(),
                set_id: "req-p".into(),
                rev: 1,
                specialist: *sp,
                record: ReportRecord {
                    attempt: 1,
                    digest: report_digest(*sp, "alpha", "req-p", 1, 1, &format!("报告-{idx}"), None),
                    aid: 10 + idx as Aid,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: if *sp == ReqSpecialist::Governance { findings.clone() } else { Vec::new() },
                },
            };
            state.apply(&op).unwrap();
            wal.append(&state, &op).unwrap();
        }

        // 未裁决先冻结：被闸门拒绝，不进状态
        let premature = FactoryWalOp::RequirementFreeze {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            frozen_by: "carol".into(),
            at_ms: 1_500,
        };
        assert!(state.apply(&premature).is_err(), "未裁决冲突禁止冻结");

        // 人工裁决（保留甲方）→ 冻结
        let adjudicate = FactoryWalOp::RequirementAdjudicate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            left: "req-p-0003".into(),
            right: "req-p-0005".into(),
            outcome: AdjudicationOutcome::KeepLeft,
            adjudicator: "carol".into(),
            reason: "保留甲方案".into(),
            at_ms: 1_600,
        };
        state.apply(&adjudicate).unwrap();
        wal.append(&state, &adjudicate).unwrap();
        let freeze = FactoryWalOp::RequirementFreeze {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            frozen_by: "carol".into(),
            at_ms: 1_700,
        };
        // 压缩前旧版原始行，没有逐条确认。旧写入已提交，仍须恢复为只读历史。
        let history_path = dir.join("history.json");
        let history = FactoryWal::new(history_path.clone(), 100);
        std::fs::copy(&wal.wal_path, &history.wal_path).unwrap();
        let historical_line = |op: &FactoryWalOp| {
            writeln!(OpenOptions::new().append(true).open(&history.wal_path).unwrap(),
                "{}", serde_json::to_string(op).unwrap()).unwrap();
        };
        assert!(state.apply(&freeze).is_err());
        historical_line(&freeze);
        let recovered_history = history.load().unwrap();
        assert!(recovered_history.requirements.get("alpha", "req-p", 1).unwrap().is_frozen());
        // 新格式的缺确认冻结行仍必须拒绝。
        wal.append(&state, &freeze).unwrap();
        let skipped = wal.load().unwrap();
        assert!(!skipped.requirements.get("alpha", "req-p", 1).unwrap().is_frozen());
        for item in &record.items {
            let op = FactoryWalOp::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-p".into(), rev: 1,
                item_id: item.item_id.clone(), by: "gina".into(), at_ms: 1_650,
            };
            state.apply(&op).unwrap();
            wal.append(&state, &op).unwrap();
        }
        state.apply(&freeze).unwrap();
        wal.append(&state, &freeze).unwrap();

        // 里程碑排期：容量 6 → 装 0001（2）、0002（3）、0003（1，合计 6）；0004（1）回池
        let milestone = FactoryWalOp::MilestoneSchedule {
            milestone_id: "ms-1".into(),
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            iteration: "iter-1".into(),
            release: "rel-2026q1".into(),
            capacity: 6,
            planner: "erin".into(),
            at_ms: 1_800,
        };
        state.apply(&milestone).unwrap();
        wal.append(&state, &milestone).unwrap();

        // 草案生成 + 签发（全段）
        let generate = FactoryWalOp::RequirementDraftGenerate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            at_ms: 1_900,
        };
        state.apply(&generate).unwrap();
        wal.append(&state, &generate).unwrap();
        let sections: Vec<DraftSection> = state
            .plans
            .drafts
            .get(&PlanStore::draft_key("alpha", "req-p", 1))
            .unwrap()
            .sections
            .clone();
        assert_eq!(sections.len(), 4);
        let issue = FactoryWalOp::RequirementDraftIssue {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            sections: sections.clone(),
            by: "carol".into(),
            at_ms: 2_000,
        };
        // 历史快照可能已经冻结，但缺少条目确认。历史只读，不得重放新版签发。
        let legacy_path = dir.join("legacy.json");
        let mut legacy = serde_json::to_value(&state).unwrap();
        let key = RequirementStore::key("alpha", "req-p", 1);
        let items = legacy["requirements"]["sets"][&key]["items"].as_array_mut().unwrap();
        items[1].as_object_mut().unwrap().remove("confirmed");
        std::fs::write(&legacy_path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let mut old_wal = FactoryWal::new(legacy_path, 100);
        let mut old = old_wal.load().unwrap();
        let old_record = old.requirements.get("alpha", "req-p", 1).unwrap();
        assert!(old_record.is_frozen() && old_record.items[1].confirmed.is_none());
        assert!(old.apply(&issue).unwrap_err().contains("未确认"));
        old_wal.append(&old, &issue).unwrap();
        let restored = old_wal.load().unwrap();
        assert!(restored.plans.drafts[&PlanStore::draft_key("alpha", "req-p", 1)].issued.is_none());

        state.apply(&issue).unwrap();
        wal.append(&state, &issue).unwrap();

        // 版本计划（两组）+ 锁定 + 故障重排 + 阻塞
        let version_plan = FactoryWalOp::RequirementVersionPlan {
            plan_id: "vp-1".into(),
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            milestone_id: "ms-1".into(),
            role: "dev".into(),
            group_capacity: [3, 4],
            planner: "erin".into(),
            at_ms: 2_100,
        };
        state.apply(&version_plan).unwrap();
        wal.append(&state, &version_plan).unwrap();
        let lock = FactoryWalOp::RequirementDispatchUpdate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            plan_id: "vp-1".into(),
            item_id: "req-p-0003".into(),
            action: DispatchAction::Lock(true),
            at_ms: 2_200,
        };
        state.apply(&lock).unwrap();
        wal.append(&state, &lock).unwrap();
        let fail = FactoryWalOp::RequirementDispatchUpdate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            plan_id: "vp-1".into(),
            item_id: "req-p-0001".into(),
            action: DispatchAction::Fail { reason: "构建环境失联".into() },
            at_ms: 2_300,
        };
        state.apply(&fail).unwrap();
        wal.append(&state, &fail).unwrap();
        let block = FactoryWalOp::RequirementDispatchUpdate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            plan_id: "vp-1".into(),
            item_id: "req-p-0002".into(),
            action: DispatchAction::Block { reason: "上游接口未定".into() },
            at_ms: 2_400,
        };
        state.apply(&block).unwrap();
        wal.append(&state, &block).unwrap();

        // 重放（重启）：需求域与规划域一致（冻结、裁决、里程碑/回池、草案签发、派发）
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.requirements, state.requirements, "WAL 重放后需求域一致");
        assert_eq!(recovered.plans, state.plans, "WAL 重放后规划域一致");
        let frozen = recovered.requirements.get("alpha", "req-p", 1).unwrap();
        assert_eq!(frozen.frozen.as_ref().unwrap().baseline_id, "req-p-b0001");
        assert_eq!(frozen.adjudications.len(), 1);
        assert_eq!(recovered.plans.milestones.get("ms-1").unwrap().item_ids, vec!["req-p-0001", "req-p-0002", "req-p-0003"]);
        assert_eq!(recovered.plans.pool.len(), 1, "超量项回池随 WAL 恢复");
        assert_eq!(recovered.plans.pool[0].item_id, "req-p-0004");
        assert_eq!(recovered.plans.pool[0].reason, crate::planning::POOL_REASON_CAPACITY);
        let draft = recovered.plans.drafts.get(&PlanStore::draft_key("alpha", "req-p", 1)).unwrap();
        assert_eq!(draft.issued.as_ref().map(|i| i.by.as_str()), Some("carol"));
        let plan = recovered.plans.plans.get("vp-1").unwrap();
        assert!(plan.entries.iter().find(|e| e.item_id == "req-p-0003").unwrap().locked);
        assert_eq!(plan.entries.iter().find(|e| e.item_id == "req-p-0001").unwrap().failures.len(), 1);
        assert!(plan.entries.iter().find(|e| e.item_id == "req-p-0002").unwrap().blocked.is_some());

        // 老版本未逐条确认，原签发包含当时的全部五条，恢复不得删除旧回链或回填确认。
        let mut historic_sections = sections.clone();
        let removed = &record.items[4];
        historic_sections.push(DraftSection {
            item_id: removed.item_id.clone(), ordinal: 5, text: removed.text.clone(),
            acceptance: removed.acceptance.clone(),
        });
        let old_issue = FactoryWalOp::RequirementDraftIssue {
            organization: "alpha".into(), set_id: "req-p".into(), rev: 1,
            sections: historic_sections, by: "carol".into(), at_ms: 2_000,
        };
        for op in [&milestone, &generate, &old_issue, &version_plan, &lock, &fail, &block] {
            historical_line(op);
        }
        let raw = history.load().unwrap();
        assert_eq!(raw.plans.drafts[&key].sections.len(), 5);
        assert!(raw.plans.drafts[&key].issued.is_some());
        assert_eq!(raw.plans.plans["vp-1"], *plan);
        assert_eq!(raw.plans.pool.len(), 2);
        history.compact(&raw).unwrap();
        let compressed = history.load().unwrap();
        assert_eq!(compressed.requirements, raw.requirements);
        assert_eq!(compressed.plans, raw.plans);
        for mut snapshot in [raw, compressed] {
            let before = snapshot.clone();
            assert!(snapshot.requirements.sets[&key].items.iter().all(|item| item.confirmed.is_none()));
            let post_confirm = FactoryWalOp::RequirementItemConfirm {
                organization: "alpha".into(), set_id: "req-p".into(), rev: 1,
                item_id: "req-p-0001".into(), by: "gina".into(), at_ms: 3_000,
            };
            let mut next = version_plan.clone();
            if let FactoryWalOp::RequirementVersionPlan { plan_id, .. } = &mut next { *plan_id = "vp-next".into(); }
            for op in [&post_confirm, &freeze, &issue, &next, &fail] {
                assert!(snapshot.apply(op).is_err());
            }
            assert_eq!(snapshot.plans, before.plans);
            assert_eq!(snapshot.requirements, before.requirements);
        }

        // 压缩后的快照同样带两个域
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.requirements, state.requirements);
        assert_eq!(compacted.plans, state.plans);

        // 被当前校验拒绝的记录不进状态：重复冻结、重复排期、冻结后裁决、缺项签发、
        // 已签发重复签发、未知派发项
        assert!(state.apply(&freeze).is_err(), "重复冻结拒绝");
        assert!(state.apply(&milestone).is_err(), "重复里程碑拒绝");
        assert!(state.apply(&FactoryWalOp::RequirementAdjudicate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            left: "req-p-0003".into(),
            right: "req-p-0005".into(),
            outcome: AdjudicationOutcome::Merge,
            adjudicator: "carol".into(),
            reason: "冻结后裁决".into(),
            at_ms: 3_000,
        })
        .is_err());
        assert!(state.apply(&FactoryWalOp::RequirementDraftIssue {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            sections: sections[..3].to_vec(),
            by: "carol".into(),
            at_ms: 3_100,
        })
        .is_err(), "缺项阻止签发");
        assert!(state.apply(&issue).is_err(), "重复签发拒绝");
        assert!(state.apply(&FactoryWalOp::RequirementDispatchUpdate {
            organization: "alpha".into(),
            set_id: "req-p".into(),
            rev: 1,
            plan_id: "vp-1".into(),
            item_id: "req-p-9999".into(),
            action: DispatchAction::Lock(true),
            at_ms: 3_200,
        })
        .is_err());
        assert_eq!(state.plans.pool.len(), 1, "被拒记录不得改状态");

        // 旧快照（没有 plans）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(v.get("plans").is_some(), "快照必须序列化 plans");
        v.as_object_mut().unwrap().remove("plans");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert_eq!(old.plans, PlanStore::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 09.1 质量证据中心：WAL 落盘与重放走同一套校验——标准登记/受控、条款登记、
    /// 冲突裁决、条款签署、模板授权、受控导出与证据登记重启后一致；被当前校验
    /// 拒绝的记录（重复登记、重复裁决、登记时已过期的证据）不进状态；旧快照
    /// （没有 standards）必须可读。
    #[test]
    fn standards_records_replay_and_are_validated_on_the_wal_path() {
        use crate::compliance::SrsInput;
        use crate::standards::{
            Adjudication, Clause, ClauseSignoff, ConflictPair, EvidenceKind, EvidenceRecord,
            ExportTemplate, StandardCategory, StandardRecord, StandardScope, StandardsStore,
        };
        let dir = std::env::temp_dir().join(format!("rongos-fwal-std-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let standard = StandardRecord {
            standard_id: "gjb-1".into(),
            category: StandardCategory::Gjb,
            version: "2024".into(),
            status: Default::default(),
            scope: StandardScope::default(),
            source: "src-formal".into(),
            registered_by: "alice".into(),
            at_ms: 1_000,
        };
        let op = FactoryWalOp::StandardsRegister(standard);
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();
        let control = FactoryWalOp::StandardsControl {
            standard_id: "gjb-1".into(),
            version: "2024".into(),
            by: "carol".into(),
            at_ms: 1_100,
        };
        state.apply(&control).unwrap();
        wal.append(&state, &control).unwrap();
        let clause = FactoryWalOp::StandardsClauseRegister(Clause {
            clause_id: "gjb-1-c1".into(),
            standard_id: "gjb-1".into(),
            standard_version: "2024".into(),
            topic: "crypto".into(),
            anchor: "p3#7".into(),
            rule_version: "r1".into(),
        });
        state.apply(&clause).unwrap();
        wal.append(&state, &clause).unwrap();
        let signoff = FactoryWalOp::StandardsClauseSignoff(ClauseSignoff {
            clause_id: "gjb-1-c1".into(),
            digest: "digest-a".into(),
            valid_until_ms: 9_000,
            signed_by: "carol".into(),
            at_ms: 1_200,
        });
        state.apply(&signoff).unwrap();
        wal.append(&state, &signoff).unwrap();
        let evidence = FactoryWalOp::EvidenceRegister(EvidenceRecord {
            record_id: "ev-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            kind: EvidenceKind::ReqReview,
            tool_identity: "tool-ci".into(),
            build_id: "build-7".into(),
            artifact_digest: "digest-a".into(),
            at_ms: 1_300,
            expires_at_ms: 8_000,
            source_ref: "wf-a".into(),
        });
        state.apply(&evidence).unwrap();
        wal.append(&state, &evidence).unwrap();
        let template = FactoryWalOp::StandardsTemplateRegister(ExportTemplate {
            template_id: "srs-t".into(),
            version: "1.0".into(),
            authorized: None,
        });
        state.apply(&template).unwrap();
        wal.append(&state, &template).unwrap();
        let authorize = FactoryWalOp::StandardsTemplateAuthorize {
            template_id: "srs-t".into(),
            version: "1.0".into(),
            by: "carol".into(),
            at_ms: 1_400,
        };
        state.apply(&authorize).unwrap();
        wal.append(&state, &authorize).unwrap();
        let export = FactoryWalOp::Gjb438cExportCreate {
            export_id: "exp-1".into(),
            template_id: "srs-t".into(),
            template_version: "1.0".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            object_type: "srs".into(),
            artifact_digest: "digest-a".into(),
            input: SrsInput {
                work_item_id: "req-a-0001".into(),
                space_id: "proj-a".into(),
                title: "边缘网关".into(),
                description: "支持离线推理".into(),
                interfaces: vec!["sensor.read@1".into()],
                acceptance_criteria: vec!["断网冷启成功".into()],
            },
            references: vec!["req-a-0001".into()],
            by: "erin".into(),
            at_ms: 1_500,
        };
        state.apply(&export).unwrap();
        wal.append(&state, &export).unwrap();

        // 重放（重启）：质量证据中心整域一致（含导出物由输入确定性重建）
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.standards, state.standards, "WAL 重放后质量证据中心状态一致");
        assert_eq!(recovered.standards.exports["exp-1"].body, state.standards.exports["exp-1"].body);

        // 压缩后的快照同样带质量证据中心状态
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.standards, state.standards);

        // 被当前校验拒绝的记录不进状态：重复登记、重复批准、登记时已过期的证据
        assert!(state.apply(&op).is_err(), "重复登记拒绝");
        assert!(state.apply(&control).is_err(), "重复批准拒绝");
        let expired = FactoryWalOp::EvidenceRegister(EvidenceRecord {
            record_id: "ev-2".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            kind: EvidenceKind::TestsPassed,
            tool_identity: "tool-ci".into(),
            build_id: "build-7".into(),
            artifact_digest: "digest-a".into(),
            at_ms: 2_000,
            expires_at_ms: 2_000,
            source_ref: "wf-a".into(),
        });
        assert!(state.apply(&expired).is_err(), "登记时已过期拒绝");
        // 未受控标准的冲突对不予裁决（裁决 op 走同一校验）
        let draft = FactoryWalOp::StandardsRegister(StandardRecord {
            standard_id: "grp-1".into(),
            category: StandardCategory::Group,
            version: "v1".into(),
            status: Default::default(),
            scope: StandardScope::default(),
            source: "src-formal".into(),
            registered_by: "alice".into(),
            at_ms: 1_600,
        });
        state.apply(&draft).unwrap();
        assert_eq!(
            state.standards.detect_conflicts(),
            vec![],
            "草稿标准不参与核查，无冲突对"
        );
        assert!(state
            .apply(&FactoryWalOp::StandardsAdjudicate {
                left: "gjb-1-c1".into(),
                right: "grp-1-c1".into(),
                outcome: Adjudication::Adopt { winner: "gjb-1-c1".into() },
                adjudicator: "carol".into(),
                basis: "国军标优先".into(),
                at_ms: 1_700,
            })
            .is_err(),
            "非冲突对（对方不存在/未受控）不予裁决"
        );
        assert_eq!(state.standards.open_conflicts(), Vec::<ConflictPair>::new());
        assert_eq!(
            recovered.standards.readiness("alpha", "proj-a", "srs", "digest-a", 2_000).missing_clause_proofs,
            Vec::<String>::new(),
            "已签署条款不进缺项"
        );
        // 旧快照（没有 standards）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("standards");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert_eq!(old.standards, StandardsStore::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 09.2 制品来源绑定、签名策略与验签、签发者撤销与离线规则库：WAL 落盘与重放走
    /// 同一套校验——工具登记/策略登记与受控、绑定登记（含确定性推导的变更记录）、验签、
    /// 签发者撤销、规则库与例外审批重启后一致；被当前校验拒绝的记录（重复登记、登记时
    /// 已过期的规则库与例外、未知算法、撤销签发者后的验签）不进状态；旧快照（没有
    /// provenance）必须可读。
    #[test]
    fn provenance_records_replay_and_are_validated_on_the_wal_path() {
        use crate::provenance::{
            encode_hex, BuildEnvironment, PolicyStatus, ProvenanceBinding, ProvenanceDependency,
            ProvenanceException, ProvenanceStore, RulePack, SignatureAlgorithm,
            SignaturePolicyRecord, SignatureSubmission, SignerRevocationAction,
            SignerRevocationRecord, ToolIdentity, TrustRoot, GAP_BUILD_ENV,
        };
        use ring::signature::{Ed25519KeyPair, KeyPair as _};
        // RFC 8032 测试向量种子（公开测试密钥，作不透明测试标识）
        let seed: [u8; 32] = [
            0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec,
            0x2c, 0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03,
            0x1c, 0xae, 0x7f, 0x60,
        ];
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
        let public = encode_hex(pair.public_key().as_ref());
        let digest = "sha256:artifact-w";
        let signature = encode_hex(pair.sign(digest.as_bytes()).as_ref());

        let dir = std::env::temp_dir().join(format!("rongos-fwal-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let tool = ToolIdentity { vendor: "acme".into(), tool_id: "builder".into(), version: "2.0".into() };
        let ops = vec![
            FactoryWalOp::ProvenanceToolRegister(tool.clone()),
            FactoryWalOp::ProvenancePolicyRegister(SignaturePolicyRecord {
                policy_id: "sig-pol".into(),
                version: "1".into(),
                algorithm: SignatureAlgorithm::Ed25519,
                trust_roots: vec![TrustRoot { root_id: "root-a".into(), public_key: public.clone() }],
                required_signers: vec!["signer-1".into()],
                status: PolicyStatus::Draft,
                registered_by: "alice".into(),
                at_ms: 1_000,
            }),
            FactoryWalOp::ProvenancePolicyControl {
                policy_id: "sig-pol".into(),
                version: "1".into(),
                by: "carol".into(),
                at_ms: 1_100,
            },
            FactoryWalOp::ProvenanceBindingRegister(ProvenanceBinding {
                binding_id: "bind-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_id: "app-edge".into(),
                artifact_digest: digest.into(),
                source_commit: "commit-aaa".into(),
                dependencies: vec![ProvenanceDependency {
                    name: "libcore".into(),
                    version: "1.2.0".into(),
                    digest: "dep-digest-1".into(),
                }],
                build_env: BuildEnvironment {
                    toolchain: "rustc-1.83".into(),
                    target: "aarch64-unknown-linux-gnu".into(),
                    env_id: "ci-runner-7".into(),
                },
                tool: tool.clone(),
                signer: "signer-1".into(),
                registered_by: "alice".into(),
                at_ms: 1_200,
            }),
            FactoryWalOp::ProvenanceSignatureVerify {
                verification_id: "ver-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                policy_id: "sig-pol".into(),
                policy_version: "1".into(),
                submission: SignatureSubmission {
                    algorithm: "ed25519".into(),
                    trust_root: "root-a".into(),
                    signer: "signer-1".into(),
                    signature: signature.clone(),
                },
                by: "erin".into(),
                at_ms: 1_300,
            },
            FactoryWalOp::ProvenanceRulePackSet(RulePack {
                pack_id: "rules-gjb".into(),
                version: "2024".into(),
                valid_until_ms: 9_000,
                registered_by: "alice".into(),
                at_ms: 1_400,
            }),
            FactoryWalOp::ProvenanceExceptionRegister(ProvenanceException {
                exception_id: "exc-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: "sha256:unbound".into(),
                requirement: GAP_BUILD_ENV.into(),
                reason: "构建环境记录待补".into(),
                approved_by: "carol".into(),
                valid_until_ms: 9_000,
                at_ms: 1_500,
            }),
            // 第二轮构建：只变源提交 → 登记确定性推导出一条变更记录（不随 op 携带）
            FactoryWalOp::ProvenanceBindingRegister(ProvenanceBinding {
                binding_id: "bind-2".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_id: "app-edge".into(),
                artifact_digest: "sha256:artifact-w2".into(),
                source_commit: "commit-bbb".into(),
                dependencies: vec![ProvenanceDependency {
                    name: "libcore".into(),
                    version: "1.2.0".into(),
                    digest: "dep-digest-1".into(),
                }],
                build_env: BuildEnvironment {
                    toolchain: "rustc-1.83".into(),
                    target: "aarch64-unknown-linux-gnu".into(),
                    env_id: "ci-runner-7".into(),
                },
                tool: tool.clone(),
                signer: "signer-1".into(),
                registered_by: "alice".into(),
                at_ms: 1_600,
            }),
            FactoryWalOp::ProvenanceSignerRevocation(SignerRevocationRecord {
                organization: "alpha".into(),
                signer: "signer-1".into(),
                action: SignerRevocationAction::Revoke,
                reason: "密钥泄露".into(),
                by: "carol".into(),
                at_ms: 1_700,
            }),
        ];
        for op in &ops {
            state.apply(op).unwrap();
            wal.append(&state, op).unwrap();
        }
        assert_eq!(state.provenance.changes.len(), 1, "变更记录由登记推导");
        assert_eq!(state.provenance.changes[0].change_id, "bind-2#source_commit");

        // 重放（重启）：09.2 整域一致（含推导的变更记录与验签结果）
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.provenance, state.provenance, "WAL 重放后来源绑定状态一致");
        assert!(recovered.provenance.signer_revoked("alpha", "signer-1"));
        assert!(
            recovered.provenance.effective_verification("alpha", "proj-a", digest).is_none(),
            "撤销后历史验签不生效"
        );

        // 压缩后的快照同样带 09.2 状态
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.provenance, state.provenance);

        // 被当前校验拒绝的记录不进状态
        assert!(state.apply(&ops[0]).is_err(), "工具身份重复登记拒绝");
        assert!(state.apply(&ops[1]).is_err(), "策略重复登记拒绝");
        assert!(state.apply(&ops[2]).is_err(), "策略重复受控拒绝");
        assert!(state.apply(&ops[3]).is_err(), "同一摘要重复绑定拒绝");
        assert!(state.apply(&ops[7]).is_err(), "同态重复撤销拒绝");
        let expired_pack = FactoryWalOp::ProvenanceRulePackSet(RulePack {
            pack_id: "rules-dead".into(),
            version: "1".into(),
            valid_until_ms: 2_000,
            registered_by: "alice".into(),
            at_ms: 2_000,
        });
        assert!(state.apply(&expired_pack).is_err(), "登记时已过期的规则库拒绝");
        let expired_exception = FactoryWalOp::ProvenanceExceptionRegister(ProvenanceException {
            exception_id: "exc-dead".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: "sha256:unbound".into(),
            requirement: GAP_BUILD_ENV.into(),
            reason: "x".into(),
            approved_by: "carol".into(),
            valid_until_ms: 2_000,
            at_ms: 2_000,
        });
        assert!(state.apply(&expired_exception).is_err(), "登记时已过期的例外拒绝");
        // 撤销态下新验签被拒（未经验证的签名保持拒绝）
        let revoked_verify = FactoryWalOp::ProvenanceSignatureVerify {
            verification_id: "ver-2".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            policy_id: "sig-pol".into(),
            policy_version: "1".into(),
            submission: SignatureSubmission {
                algorithm: "ed25519".into(),
                trust_root: "root-a".into(),
                signer: "signer-1".into(),
                signature: signature.clone(),
            },
            by: "erin".into(),
            at_ms: 2_100,
        };
        assert!(state.apply(&revoked_verify).is_err(), "撤销签发者的验签拒绝");
        // 未知算法同样被拒
        let unknown_algo = FactoryWalOp::ProvenanceSignatureVerify {
            verification_id: "ver-3".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            policy_id: "sig-pol".into(),
            policy_version: "1".into(),
            submission: SignatureSubmission {
                algorithm: "rsa-pss".into(),
                trust_root: "root-a".into(),
                signer: "signer-1".into(),
                signature,
            },
            by: "erin".into(),
            at_ms: 2_200,
        };
        assert!(state.apply(&unknown_algo).is_err(), "未知算法拒绝");
        assert_eq!(state.provenance, recovered.provenance, "被拒记录不得改状态");

        // 旧快照（没有 provenance）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("provenance");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert_eq!(old.provenance, ProvenanceStore::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 09.3 晋升链路与重核、分级与跨域授权、测评结论、测试结果与评价回写、分保范围确认
    /// 与材料、制度版本与工单钉版重放：WAL 落盘与重放走同一套校验；评价与钉版内容由已
    /// 落地数据确定性重建；被当前校验拒绝的记录（越级晋升、未授权重放、登记时已过期的
    /// 授权、重复晋升）不进状态；旧快照（没有 promotions）必须可读。
    #[test]
    fn promotion_records_replay_and_are_validated_on_the_wal_path() {
        use crate::promotion::{
            ApprovalBinding, ApprovalObjectKind, ApprovalRequest, AssessmentConclusion, AssessmentRecord,
            AssuranceMaterials, AssuranceScopeConfirmation, ClassificationLevel, ClassificationMark,
            CrossDomainApproval, LibraryStage, PolicyVersionRecord, PolicyVersionStatus, PromotionRequest,
            PromotionStore, ReplayAuthorization, StageEntry, TestCase, TestResultRecord,
        };
        use crate::standards::{
            Clause, ClauseSignoff, StandardCategory, StandardRecord, StandardScope, StandardStatus,
        };
        let dir = std::env::temp_dir().join(format!("rongos-fwal-promo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();
        let digest = "sha256:artifact-a";
        state.provenance = crate::provenance::tests::signed_product(digest, "p1");
        (state.builds, state.designs, state.requirements) = crate::release::tests::direct_product_build();
        wal.compact(&state).unwrap();

        // 前置：受控标准 + 条款 + 签署（重核的适用范围面）
        let standard = FactoryWalOp::StandardsRegister(StandardRecord {
            standard_id: "gjb-1".into(),
            category: StandardCategory::Gjb,
            version: "2024".into(),
            status: StandardStatus::Draft,
            scope: StandardScope {
                organizations: vec!["alpha".into()],
                spaces: vec!["proj-a".into()],
                object_types: vec![],
            },
            source: "src-formal".into(),
            registered_by: "alice".into(),
            at_ms: 1_000,
        });
        state.apply(&standard).unwrap();
        wal.append(&state, &standard).unwrap();
        let control = FactoryWalOp::StandardsControl {
            standard_id: "gjb-1".into(),
            version: "2024".into(),
            by: "carol".into(),
            at_ms: 1_100,
        };
        state.apply(&control).unwrap();
        wal.append(&state, &control).unwrap();
        let clause = FactoryWalOp::StandardsClauseRegister(Clause {
            clause_id: "c-sec".into(),
            standard_id: "gjb-1".into(),
            standard_version: "2024".into(),
            topic: "secret".into(),
            anchor: "p1#1".into(),
            rule_version: "r1".into(),
        });
        state.apply(&clause).unwrap();
        wal.append(&state, &clause).unwrap();
        let signoff = FactoryWalOp::StandardsClauseSignoff(ClauseSignoff {
            clause_id: "c-sec".into(),
            digest: digest.into(),
            valid_until_ms: 9_000,
            signed_by: "carol".into(),
            at_ms: 1_200,
        });
        state.apply(&signoff).unwrap();
        wal.append(&state, &signoff).unwrap();

        let push = |state: &mut FactoryStateSnapshot, wal: &mut FactoryWal, op: FactoryWalOp| {
            state.apply(&op).expect("记录应通过校验");
            wal.append(state, &op).expect("记录应落盘");
        };

        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PromotionStageRegister(StageEntry {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                stage: LibraryStage::Dev,
                // 作者基准 = 入库登记人（认证调用方）
                author: "erin".into(),
                registered_by: "erin".into(),
                at_ms: 1_300,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::ClassificationMarkSet(ClassificationMark {
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                level: ClassificationLevel::Internal,
                marked_by: "carol".into(),
                at_ms: 1_400,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::AssessmentRegister(AssessmentRecord {
                assessment_id: "as-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                authority: "authority-1".into(),
                conclusion: AssessmentConclusion::Passed,
                materials_ref: "mat-1".into(),
                valid_until_ms: 9_000,
                at_ms: 1_500,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::CrossDomainApprovalRegister(CrossDomainApproval {
                approval_id: "cd-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                from_space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                approved_by: "carol".into(),
                reason: "分保跨域".into(),
                valid_until_ms: 9_000,
                at_ms: 1_600,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::TestResultRegister(TestResultRecord {
                result_id: "tr-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                tool_identity: "tool-ci".into(),
                build_id: "build-7".into(),
                process_exit_code: 0,
                cases: vec![
                    TestCase { case_id: "t1".into(), passed: true },
                    TestCase { case_id: "t2".into(), passed: true },
                ],
                source_ref: "wf-a".into(),
                at_ms: 1_700,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::ReleaseQualityGate {
                evaluation_id: "ev-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                subject: "release".into(),
                by: "carol".into(),
                at_ms: 1_800,
            },
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::AssuranceScopeConfirm(AssuranceScopeConfirmation {
                confirmation_id: "cf-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "release".into(),
                artifact_digest: digest.into(),
                standards: vec!["gjb-1@2024".into()],
                confirmed_by: "carol".into(),
                at_ms: 1_900,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::AssuranceMaterialsRegister(AssuranceMaterials {
                materials_id: "mt-1".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                audit_ref: "audit-1".into(),
                assessment_ref: "mat-1".into(),
                registered_by: "carol".into(),
                at_ms: 2_000,
            }),
        );
        let promotion = FactoryWalOp::PromotionCreate(PromotionRequest {
            promotion_id: "pr-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            to_stage: LibraryStage::Controlled,
            object_type: "release".into(),
            signer: "carol".into(),
            qa: vec![("carol".into(), "proj-a".into())],
            at_ms: 2_100,
        });
        push(&mut state, &mut wal, promotion.clone());
        // 审批对象绑定与审批记录（审批时刻重核随 op 重放同源）
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::ApprovalObjectBind(ApprovalBinding {
                kind: ApprovalObjectKind::WorkflowGate,
                object_id: "wf-1".into(),
                step_id: None,
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                object_type: "release".into(),
                artifact_digest: digest.into(),
                bound_by: "alice".into(),
                at_ms: 2_250,
            }),
        );
        let approval = FactoryWalOp::QualityApprove(ApprovalRequest {
            approval_id: "ap-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            object_type: "release".into(),
            artifact_digest: digest.into(),
            subject: "设计门禁审批".into(),
            signer: "carol".into(),
            qa: vec![("carol".into(), "proj-a".into())],
            at_ms: 2_260,
        });
        push(&mut state, &mut wal, approval.clone());
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PromotionCreate(PromotionRequest {
                promotion_id: "pr-2".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                target_space_id: "proj-a".into(),
                artifact_digest: digest.into(),
                to_stage: LibraryStage::Product,
                object_type: "release".into(),
                signer: "carol".into(),
                qa: vec![("carol".into(), "proj-a".into())],
                at_ms: 2_270,
            }),
        );



        // 制度版本与工单钉版重放：wo-a 钉 v1（当时最新受控），随后 v2 受控（新工单执行新版）
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PolicyVersionRegister(PolicyVersionRecord {
                policy_id: "proc-1".into(),
                version: "1".into(),
                status: PolicyVersionStatus::Draft,
                source: "src-formal".into(),
                registered_by: "alice".into(),
                at_ms: 2_300,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PolicyVersionControl {
                policy_id: "proc-1".into(),
                version: "1".into(),
                by: "carol".into(),
                at_ms: 2_400,
            },
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::WorkOrderPin {
                work_order_id: "wo-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                policy_id: "proc-1".into(),
                by: "alice".into(),
                at_ms: 2_500,
            },
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PolicyVersionRegister(PolicyVersionRecord {
                policy_id: "proc-1".into(),
                version: "2".into(),
                status: PolicyVersionStatus::Draft,
                source: "src-formal".into(),
                registered_by: "alice".into(),
                at_ms: 2_550,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PolicyVersionControl {
                policy_id: "proc-1".into(),
                version: "2".into(),
                by: "carol".into(),
                at_ms: 2_600,
            },
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::ReplayAuthorizationRegister(ReplayAuthorization {
                authorization_id: "ra-1".into(),
                work_order_id: "wo-a".into(),
                policy_id: "proc-1".into(),
                version: "1".into(),
                authorized_by: "carol".into(),
                valid_until_ms: 9_000,
                at_ms: 2_600,
            }),
        );
        push(
            &mut state,
            &mut wal,
            FactoryWalOp::PolicyReplay {
                replay_id: "rp-1".into(),
                work_order_id: "wo-a".into(),
                by: "alice".into(),
                at_ms: 2_700,
            },
        );

        // 重放（重启）：09.3 整域一致（评价与钉版内容由已落地数据确定性重建）
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.promotions, state.promotions, "WAL 重放后 09.3 状态一致");
        assert_eq!(recovered.promotions.evaluations.len(), 1);
        assert!(recovered.promotions.evaluations[0].met);
        assert_eq!(recovered.promotions.work_order_pins["wo-a"].pinned_version, "1");
        assert_eq!(recovered.promotions.replays[0].version, "1");
        assert_eq!(recovered.promotions.replays[0].latest_version.as_deref(), Some("2"));
        assert_eq!(recovered.promotions.approvals.len(), 1);
        assert_eq!(recovered.promotions.approvals[0].approver, "carol");
        assert_eq!(recovered.promotions.approvals[0].author, "erin");
        assert!(recovered.promotions.approval_bindings.contains_key("workflow-gate:wf-1"));

        // 压缩后的快照同样带 09.3 状态
        wal.compact(&state).unwrap();
        let compacted = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(compacted.promotions, state.promotions);

        // 被当前校验拒绝的记录不进状态
        assert!(state.apply(&promotion).is_err(), "重复晋升 ID 拒绝");
        let skip = FactoryWalOp::PromotionCreate(PromotionRequest {
            promotion_id: "pr-skip".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            to_stage: LibraryStage::Product,
            object_type: "release".into(),
            signer: "carol".into(),
            qa: vec![("carol".into(), "proj-a".into())],
            at_ms: 2_800,
        });
        assert!(state.apply(&skip).is_err(), "越级晋升拒绝");
        assert!(state.apply(&approval).is_err(), "重复审批 ID 拒绝");
        let self_approval = FactoryWalOp::QualityApprove(ApprovalRequest {
            approval_id: "ap-self".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            target_space_id: "proj-a".into(),
            object_type: "release".into(),
            artifact_digest: digest.into(),
            subject: "自签".into(),
            signer: "erin".into(),
            qa: vec![("erin".into(), "proj-a".into())],
            at_ms: 2_850,
        });
        assert!(state.apply(&self_approval).is_err(), "自签审批拒绝");
        let forged_author = FactoryWalOp::PromotionStageRegister(StageEntry {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: "sha256:artifact-c".into(),
            stage: LibraryStage::Dev,
            author: "alice".into(),
            registered_by: "erin".into(),
            at_ms: 2_860,
        });
        assert!(state.apply(&forged_author).is_err(), "自报作者入库拒绝");
        let unauthorized = FactoryWalOp::PolicyReplay {
            replay_id: "rp-2".into(),
            work_order_id: "wo-b".into(),
            by: "alice".into(),
            at_ms: 2_900,
        };
        assert!(state.apply(&unauthorized).is_err(), "未钉版工单重放拒绝");
        let dead_approval = FactoryWalOp::CrossDomainApprovalRegister(CrossDomainApproval {
            approval_id: "cd-dead".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            from_space_id: "proj-a".into(),
            artifact_digest: digest.into(),
            approved_by: "carol".into(),
            reason: "死授权".into(),
            valid_until_ms: 3_000,
            at_ms: 3_000,
        });
        assert!(state.apply(&dead_approval).is_err(), "登记时已过期的授权拒绝");
        // 无测试结果记录的发布核查：未达标评价照样回写（无记录视为未达标）
        let gate = FactoryWalOp::ReleaseQualityGate {
            evaluation_id: "ev-2".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            artifact_digest: "sha256:artifact-b".into(),
            subject: "release".into(),
            by: "carol".into(),
            at_ms: 3_100,
        };
        state.apply(&gate).unwrap();
        assert!(
            !state
                .promotions
                .latest_evaluation("alpha", "proj-a", "sha256:artifact-b")
                .unwrap()
                .met
        );

        // 旧快照（没有 promotions）必须可读
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("promotions");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert_eq!(old.promotions, PromotionStore::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// F-9：`MarketVersionRevoke` 是两步变更的重放臂，而 `load` 逐行就地 apply、失败只跳过该行——
    /// 通知的纯校验必须全部前移到 `revoke_version` 之前，否则一条非法通知会让该行「被拒」但版本
    /// 已撤回、通知半入库。
    #[test]
    fn wal_replay_of_version_revoke_validates_every_notice_before_revoking() {
        use crate::dsl::DslInterfaces;
        use crate::market::{ComponentCategory, VersionStatus};

        fn snapshot_with_version() -> FactoryStateSnapshot {
            let mut snap = FactoryStateSnapshot::default();
            snap.market
                .register_version(
                    &AssetCatalog::default(),
                    ComponentVersion {
                        component_id: "comp-rv".into(),
                        version: "1.0.0".into(),
                        organization: "alpha".into(),
                        space_id: "proj-a".into(),
                        category: ComponentCategory::Business,
                        name: "comp-rv 构件".into(),
                        artifact_digest: "sha256:rv".into(),
                        interfaces: DslInterfaces { provides: vec![], requires: vec![] },
                        inputs: vec![],
                        outputs: vec![],
                        properties: vec![],
                        entrypoint: Some("hook.sh".into()),
                        dependencies: vec![],
                        license: None,
                        source: None,
                        quality: None,
                        status: VersionStatus::Draft,
                        registered_by: "alice".into(),
                        at_ms: 1_000,
                        history: vec![],
                    },
                )
                .unwrap();
            snap
        }

        fn notice(notice_id: &str) -> RevocationNotice {
            RevocationNotice {
                notice_id: notice_id.into(),
                organization: "alpha".into(),
                consumer_space_id: "proj-b".into(),
                consumer_project_id: "proj-consumer".into(),
                blueprint_id: String::new(),
                release_id: String::new(),
                usage_id: "asm-1".into(),
                component_id: "comp-rv".into(),
                version: "1.0.0".into(),
                artifact_digest: "sha256:rv".into(),
                reason: "发现安全缺陷".into(),
                revoked_by: "alice".into(),
                at_ms: 2_000,
            }
        }

        let revoke = |notices: Vec<RevocationNotice>| FactoryWalOp::MarketVersionRevoke {
            component_id: "comp-rv".into(),
            version: "1.0.0".into(),
            reason: "发现安全缺陷".into(),
            by: "alice".into(),
            at_ms: 2_000,
            notices,
        };

        // 单条非法通知（notice_id 为空）：整行被拒，版本不得被撤回、通知不得入库
        let mut snap = snapshot_with_version();
        assert!(snap.apply(&revoke(vec![notice("")])).is_err());
        assert_eq!(
            snap.market.version("comp-rv", "1.0.0").unwrap().status,
            VersionStatus::Draft,
            "被拒的行不得留下已撤回的版本"
        );
        assert!(snap.previews.notices.is_empty());

        // 合法 + 非法混排：同样整行被拒（不得半入库）
        let mut snap = snapshot_with_version();
        assert!(snap.apply(&revoke(vec![notice("rnotice-1"), notice("")])).is_err());
        assert_eq!(
            snap.market.version("comp-rv", "1.0.0").unwrap().status,
            VersionStatus::Draft
        );
        assert!(snap.previews.notices.is_empty(), "部分通知不得入库");

        // 全部合法：版本已撤回、通知已入库
        let mut snap = snapshot_with_version();
        snap.apply(&revoke(vec![notice("rnotice-1")])).unwrap();
        assert_eq!(
            snap.market.version("comp-rv", "1.0.0").unwrap().status,
            VersionStatus::Revoked
        );
        assert_eq!(snap.previews.notices.len(), 1);
        assert!(snap.previews.notices.contains_key("rnotice-1"));
    }

    /// 11 册 11.1：旧快照没有 `firmware` 字段必须可读（`serde(default)`）；
    /// 四类 `FirmwareApply` 依次重放后 store 齐全；错架构经 apply 被拒且状态不变。
    #[test]
    fn firmware_snapshot_default_and_replay() {
        use crate::firmware::{
            FirmwareArch, FirmwareBoard, FirmwareBuild, FirmwareSim, FirmwareStore, TestBoard,
        };

        // (a) 旧快照 JSON（无 firmware 键）能反序列化且 firmware 为空
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("firmware");
        let old: FactoryStateSnapshot = serde_json::from_value(v).unwrap();
        assert_eq!(old.firmware, FirmwareStore::default());
        assert!(old.firmware.test_boards.is_empty());
        assert!(old.firmware.builds.is_empty());
        assert!(old.firmware.sims.is_empty());
        assert!(old.firmware.boards.is_empty());

        let tool = |vendor: &str, tool_id: &str, version: &str| ToolIdentity {
            vendor: vendor.into(),
            tool_id: tool_id.into(),
            version: version.into(),
        };
        let board = TestBoard {
            board_serial: "board-a1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            model: "device-a1".into(),
            authorized_by: "root".into(),
            at_ms: 10,
        };
        let build = FirmwareBuild {
            build_id: "build-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            model_digest: "sha256:model-1".into(),
            generator: tool("rongos", "rongos-mcp-tools", "0.1.0"),
            source_commit: "abc123".into(),
            toolchain: tool("gcc", "aarch64-linux-gnu-gcc", "12.1.0"),
            compile_args: vec!["-O2".into()],
            target_arch: FirmwareArch::Aarch64,
            elf_arch: FirmwareArch::Aarch64,
            image_digest: "sha256:image-1".into(),
            by: "alice".into(),
            at_ms: 20,
        };
        let sim = FirmwareSim {
            sim_id: "sim-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            image_digest: "sha256:image-1".into(),
            emulator: tool("qemu", "qemu-system-aarch64", "8.0.0"),
            scenario: "boot-to-shell".into(),
            passed: true,
            evidence_digest: "sha256:evidence-1".into(),
            by: "alice".into(),
            at_ms: 30,
        };
        let record = FirmwareBoard {
            record_id: "rec-1".into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            image_digest: "sha256:image-1".into(),
            board_serial: "board-a1".into(),
            unit_passed: true,
            integration_passed: true,
            device_receipt: "receipt-1".into(),
            by: "alice".into(),
            at_ms: 40,
        };

        // (b) 四条 FirmwareApply 依次重放
        let mut snap = FactoryStateSnapshot::default();
        snap.apply(&FactoryWalOp::FirmwareApply {
            op: FirmwareWalOp::RecordTestBoard(board.clone()),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::FirmwareApply {
            op: FirmwareWalOp::RecordBuild(build.clone()),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::FirmwareApply {
            op: FirmwareWalOp::RecordSim(sim.clone()),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::FirmwareApply {
            op: FirmwareWalOp::RecordBoard(record.clone()),
        })
        .unwrap();
        assert_eq!(snap.firmware.test_boards.len(), 1);
        assert_eq!(snap.firmware.builds.len(), 1);
        assert_eq!(snap.firmware.sims.len(), 1);
        assert_eq!(snap.firmware.boards.len(), 1);

        // 错架构构建经 apply 被拒且状态不变
        let before = snap.clone();
        let mut wrong = build.clone();
        wrong.build_id = "build-wrong".into();
        wrong.target_arch = FirmwareArch::X86_64;
        wrong.elf_arch = FirmwareArch::Aarch64;
        let err = snap
            .apply(&FactoryWalOp::FirmwareApply {
                op: FirmwareWalOp::RecordBuild(wrong),
            })
            .expect_err("错架构重放必须被拒");
        assert!(err.starts_with("wrong-target"), "{err}");
        assert_eq!(snap, before, "被拒的重放不得改变状态");
        assert!(!snap.firmware.builds.contains_key("build-wrong"));
    }

    fn sched_node(id: &str, token: &str) -> NodeRecord {
        NodeRecord {
            node_id: id.into(),
            token_sha256: token.into(),
            capacity: 2,
            teams: vec!["team-a".into()],
            sandbox_active: true,
            state: NodeState::Active,
        }
    }

    fn sched_team(team: &str) -> TeamProfile {
        TeamProfile {
            team: team.into(),
            spaces: vec!["proj-a".into()],
            lines: vec!["main".into()],
            department: "dept-a".into(),
        }
    }

    fn sched_task(id: &str, team: &str) -> TaskRecord {
        TaskRecord {
            task_id: id.into(),
            space_id: "proj-a".into(),
            line: "main".into(),
            title: "构建任务".into(),
            priority: 5,
            team: team.into(),
            sandbox_required: true,
            workspace: String::new(),
            state: TaskState::Queued,
        }
    }

    fn sched_lease(task_id: &str, attempt: u64, node_id: &str, expires_at_ms: u64) -> LeaseRecord {
        LeaseRecord {
            task_id: task_id.into(),
            attempt,
            node_id: node_id.into(),
            expires_at_ms,
            state: LeaseState::Held,
        }
    }

    fn write_sched_wal(dir: &std::path::Path, ops: &[FactoryWalOp]) -> std::path::PathBuf {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let snap_path = dir.join("factory.state.json");
        let wal = FactoryWal::new(snap_path.clone(), 100);
        let mut lines = String::new();
        for op in ops {
            lines.push_str(&serde_json::to_string(op).unwrap());
            lines.push('\n');
        }
        std::fs::write(wal.wal_path(), lines).unwrap();
        snap_path
    }

    #[test]
    fn scheduler_wal_ops_round_trip_and_replay() {
        let ops = vec![
            FactoryWalOp::NodeRegister { node: sched_node("n1", "sha256:aa") },
            FactoryWalOp::TeamProfileSet { profile: sched_team("team-a") },
            FactoryWalOp::TaskSubmit { task: sched_task("t1", "team-a") },
            FactoryWalOp::TaskLease { lease: sched_lease("t1", 1, "n1", 1_500) },
            FactoryWalOp::NodeState { node_id: "n1".into(), state: NodeState::Suspended },
            FactoryWalOp::TaskSettled {
                task_id: "t1".into(),
                attempt: 1,
                node_id: "n1".into(),
                digest: "sha256:res".into(),
                summary: "ok".into(),
                at_ms: 1_400,
            },
            FactoryWalOp::TaskCancelled { task_id: "t1".into(), reason: "已完成".into() },
        ];

        for op in &ops {
            let json = serde_json::to_string(op).unwrap();
            let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
            assert_eq!(format!("{back:?}"), format!("{op:?}"), "WAL 记录往返必须稳定");
        }

        let mut snap = FactoryStateSnapshot::default();
        for op in &ops {
            snap.apply(op).expect("合法调度 op 必须可应用");
        }
        assert_eq!(snap.nodes["n1"].state, NodeState::Suspended);
        assert_eq!(snap.teams["team-a"], sched_team("team-a"));
        assert_eq!(snap.tasks["t1"].state, TaskState::Completed, "已完成任务 Cancel 被跳过");
        assert_eq!(snap.leases.len(), 1);
        assert_eq!(snap.leases[0].state, LeaseState::Committed);
        assert_eq!(snap.task_results["t1"].digest, "sha256:res");
        assert_eq!(snap.task_results["t1"].summary, "ok");
        assert_eq!(snap.task_results["t1"].at_ms, 1_400);
        assert_eq!(snap.task_results["t1"].node_id, "n1");

        let dir = std::env::temp_dir().join(format!("rongos-fwal-sched-rt-{}", std::process::id()));
        let snap_path = write_sched_wal(&dir, &ops);
        let loaded = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(loaded, snap, "WAL 重放结果必须与直接落账一致");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_settled_rejects_old_attempt_replay() {
        let ops = vec![
            FactoryWalOp::TaskSubmit { task: sched_task("t1", "team-a") },
            FactoryWalOp::TaskLease { lease: sched_lease("t1", 1, "n1", 200) },
            FactoryWalOp::TaskLease { lease: sched_lease("t1", 2, "n2", 300) },
            // 旧尝试号结果：在租约切换后到达，必须被拒
            FactoryWalOp::TaskSettled {
                task_id: "t1".into(),
                attempt: 1,
                node_id: "n1".into(),
                digest: "sha256:old".into(),
                summary: "旧结果".into(),
                at_ms: 250,
            },
            // 当前尝试号结果：生效
            FactoryWalOp::TaskSettled {
                task_id: "t1".into(),
                attempt: 2,
                node_id: "n2".into(),
                digest: "sha256:new".into(),
                summary: "新结果".into(),
                at_ms: 280,
            },
            // 已成 Committed 的租约再次提交（即使正文不同）也不得覆盖
            FactoryWalOp::TaskSettled {
                task_id: "t1".into(),
                attempt: 2,
                node_id: "n2".into(),
                digest: "sha256:tampered".into(),
                summary: "篡改".into(),
                at_ms: 290,
            },
        ];

        let mut snap = FactoryStateSnapshot::default();
        snap.apply(&ops[0]).unwrap();
        snap.apply(&ops[1]).unwrap();
        snap.apply(&ops[2]).unwrap();
        assert_eq!(snap.leases[0].state, LeaseState::Released);
        assert_eq!(snap.leases[1].state, LeaseState::Held);

        let old = snap.apply(&ops[3]).unwrap_err();
        assert!(old.contains("旧"), "旧尝试号应被幂等拒绝: {old}");
        assert_eq!(snap.tasks["t1"].state, TaskState::Dispatched);
        assert_eq!(snap.leases[0].state, LeaseState::Released);
        assert_eq!(snap.leases[1].state, LeaseState::Held);
        assert!(!snap.task_results.contains_key("t1"), "旧结果不得落账");

        snap.apply(&ops[4]).unwrap();
        assert_eq!(snap.tasks["t1"].state, TaskState::Completed);
        assert_eq!(snap.leases[1].state, LeaseState::Committed);
        assert_eq!(snap.task_results["t1"].attempt, 2);
        assert_eq!(snap.task_results["t1"].digest, "sha256:new");

        assert!(snap.apply(&ops[5]).is_err(), "已提交租约不可再次提交");
        assert_eq!(snap.task_results["t1"].digest, "sha256:new", "旧/重复结果不得覆盖新结果");
        assert_eq!(snap.task_results["t1"].summary, "新结果");

        // 旧结果行落进 WAL 后重放同样跳过，全程结果以新尝试号为准
        let dir = std::env::temp_dir().join(format!("rongos-fwal-sched-old-{}", std::process::id()));
        let snap_path = write_sched_wal(&dir, &ops);
        let loaded = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(loaded.tasks["t1"].state, TaskState::Completed);
        assert_eq!(loaded.task_results["t1"].digest, "sha256:new");
        assert_eq!(loaded.task_results["t1"].summary, "新结果");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_lease_keeps_at_most_one_held_lease_per_task() {
        let mut snap = FactoryStateSnapshot::default();
        snap.apply(&FactoryWalOp::TaskSubmit { task: sched_task("t1", "team-a") }).unwrap();
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t1", 1, "n1", 200) }).unwrap();
        assert_eq!(snap.tasks["t1"].state, TaskState::Dispatched, "落租约即转派发态");

        // 同任务同尝试号重放不追加第二条
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t1", 1, "n1", 200) }).unwrap();
        assert_eq!(snap.leases.len(), 1, "重放同一租约必须幂等");

        // 新尝试号落租约：旧 Held 先置 Released，绝不会同时存在两个 Held
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t1", 2, "n2", 300) }).unwrap();
        assert_eq!(snap.leases.len(), 2);
        assert_eq!(
            snap.leases.iter().filter(|l| l.state == LeaseState::Held).count(),
            1,
            "一个任务同时至多一个 Held"
        );
        assert_eq!(snap.leases[0].state, LeaseState::Released);
        assert_eq!(snap.leases[1].state, LeaseState::Held);
        assert_eq!(snap.leases[1].attempt, 2);
        assert_eq!(snap.leases[1].node_id, "n2");

        // 未注册任务的租约被拒
        assert!(snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("missing", 1, "n1", 1) }).is_err());
    }

    #[test]
    fn task_cancelled_skips_completed_task_and_releases_held_lease() {
        let mut snap = FactoryStateSnapshot::default();

        // 已完成任务：取消跳过，租约保持 Committed
        snap.apply(&FactoryWalOp::TaskSubmit { task: sched_task("t-done", "team-a") }).unwrap();
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t-done", 1, "n1", 200) }).unwrap();
        snap.apply(&FactoryWalOp::TaskSettled {
            task_id: "t-done".into(),
            attempt: 1,
            node_id: "n1".into(),
            digest: "sha256:done".into(),
            summary: "完成".into(),
            at_ms: 100,
        })
        .unwrap();
        snap.apply(&FactoryWalOp::TaskCancelled { task_id: "t-done".into(), reason: "x".into() }).unwrap();
        assert_eq!(snap.tasks["t-done"].state, TaskState::Completed, "已完成任务取消必须跳过");
        assert_eq!(snap.leases[0].state, LeaseState::Committed);

        // 已派发任务：取消 → Cancelled，Held 租约置 Released
        snap.apply(&FactoryWalOp::TaskSubmit { task: sched_task("t-run", "team-a") }).unwrap();
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t-run", 1, "n2", 500) }).unwrap();
        snap.apply(&FactoryWalOp::TaskCancelled { task_id: "t-run".into(), reason: "中止".into() }).unwrap();
        assert_eq!(snap.tasks["t-run"].state, TaskState::Cancelled);
        assert_eq!(snap.leases[1].state, LeaseState::Released);

        // 排队任务：直接取消
        snap.apply(&FactoryWalOp::TaskSubmit { task: sched_task("t-q", "team-a") }).unwrap();
        snap.apply(&FactoryWalOp::TaskCancelled { task_id: "t-q".into(), reason: "撤销".into() }).unwrap();
        assert_eq!(snap.tasks["t-q"].state, TaskState::Cancelled);

        // 幂等：再次取消不报错不改状态；未知任务报错
        snap.apply(&FactoryWalOp::TaskCancelled { task_id: "t-run".into(), reason: "再次".into() }).unwrap();
        assert_eq!(snap.tasks["t-run"].state, TaskState::Cancelled);
        assert!(snap
            .apply(&FactoryWalOp::TaskCancelled { task_id: "missing".into(), reason: "x".into() })
            .is_err());
    }

    #[test]
    fn lease_expired_marks_matching_held_lease_and_requeues_task() {
        let ops = vec![
            FactoryWalOp::TaskSubmit { task: sched_task("t1", "team-a") },
            FactoryWalOp::TaskLease { lease: sched_lease("t1", 1, "n1", 200) },
            FactoryWalOp::LeaseExpired { task_id: "t1".into(), attempt: 1 },
        ];
        for op in &ops {
            let json = serde_json::to_string(op).unwrap();
            let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
            assert_eq!(format!("{back:?}"), format!("{op:?}"), "LeaseExpired 往返必须稳定");
        }

        let mut snap = FactoryStateSnapshot::default();
        for op in &ops {
            snap.apply(op).expect("合法调度 op 必须可应用");
        }
        assert_eq!(snap.leases[0].state, LeaseState::Expired);
        assert_eq!(snap.tasks["t1"].state, TaskState::Queued, "到期回收后任务回 Queued 待重分配");

        // 不匹配的 LeaseExpired（未知任务 / 错误尝试号 / 已终结租约）幂等忽略，不改状态
        let before = snap.clone();
        snap.apply(&FactoryWalOp::LeaseExpired { task_id: "missing".into(), attempt: 1 }).unwrap();
        snap.apply(&FactoryWalOp::LeaseExpired { task_id: "t1".into(), attempt: 9 }).unwrap();
        snap.apply(&FactoryWalOp::LeaseExpired { task_id: "t1".into(), attempt: 1 }).unwrap();
        assert_eq!(snap, before, "不匹配的到期记录必须忽略");

        // 新尝试号租约重放：旧 Expired 不动，新租约 Held，任务转 Dispatched
        snap.apply(&FactoryWalOp::TaskLease { lease: sched_lease("t1", 2, "n2", 400) }).unwrap();
        assert_eq!(snap.leases.len(), 2);
        assert_eq!(snap.leases[0].state, LeaseState::Expired);
        assert_eq!(snap.leases[1].state, LeaseState::Held);
        assert_eq!(snap.tasks["t1"].state, TaskState::Dispatched);
    }

    #[test]
    fn node_register_replaces_record_and_updates_token() {
        let mut snap = FactoryStateSnapshot::default();
        snap.apply(&FactoryWalOp::NodeRegister { node: sched_node("n1", "sha-old") }).unwrap();
        let mut updated = sched_node("n1", "sha-new");
        updated.capacity = 4;
        updated.teams = vec!["team-b".into()];
        updated.state = NodeState::Suspended;
        snap.apply(&FactoryWalOp::NodeRegister { node: updated.clone() }).unwrap();
        assert_eq!(snap.nodes["n1"], updated, "同 id 重注册为整体替换");
        assert_eq!(snap.nodes["n1"].token_sha256, "sha-new", "token 摘要必须更新");

        // NodeState 仅改状态
        snap.apply(&FactoryWalOp::NodeState { node_id: "n1".into(), state: NodeState::Revoked }).unwrap();
        assert_eq!(snap.nodes["n1"].state, NodeState::Revoked);
        assert!(snap
            .apply(&FactoryWalOp::NodeState { node_id: "missing".into(), state: NodeState::Active })
            .is_err());

        // 不变量校验：空 token / 空团队 / 容量 0 拒绝
        let mut bad = sched_node("n2", "");
        assert!(snap.apply(&FactoryWalOp::NodeRegister { node: bad.clone() }).is_err());
        bad = sched_node("n2", "sha");
        bad.teams.clear();
        assert!(snap.apply(&FactoryWalOp::NodeRegister { node: bad.clone() }).is_err());
        bad = sched_node("n2", "sha");
        bad.capacity = 0;
        assert!(snap.apply(&FactoryWalOp::NodeRegister { node: bad }).is_err());
        assert!(!snap.nodes.contains_key("n2"));
    }

    #[test]
    fn a_snapshot_without_scheduler_fields_loads_as_empty() {
        let mut value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        for key in ["nodes", "teams", "tasks", "leases", "task_results"] {
            assert!(value.get(key).is_some(), "快照必须序列化 {key}");
            value.as_object_mut().unwrap().remove(key);
        }
        let snap: FactoryStateSnapshot = serde_json::from_value(value).unwrap();
        assert!(snap.nodes.is_empty());
        assert!(snap.teams.is_empty());
        assert!(snap.tasks.is_empty());
        assert!(snap.leases.is_empty());
        assert!(snap.task_results.is_empty());

        // 旧快照文件（无调度字段）+ 仅含旧 op 的 WAL 经 load 可读
        let dir = std::env::temp_dir().join(format!("rongos-fwal-sched-old-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");
        let mut old_value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        for key in ["nodes", "teams", "tasks", "leases", "task_results"] {
            old_value.as_object_mut().unwrap().remove(key);
        }
        std::fs::write(&snap_path, serde_json::to_string(&old_value).unwrap()).unwrap();
        let wal = FactoryWal::new(snap_path.clone(), 100);
        let sp = Space {
            id: "dept-old".into(),
            name: "旧部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 10_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        std::fs::write(
            wal.wal_path(),
            format!("{}\n", serde_json::to_string(&FactoryWalOp::SpaceCreate(sp)).unwrap()),
        )
        .unwrap();
        let loaded = FactoryWal::new(snap_path, 100).load().expect("旧快照与旧 WAL 必须可加载");
        assert!(loaded.spaces.get("dept-old").is_some(), "旧 op 重放不受影响");
        assert!(loaded.nodes.is_empty());
        assert!(loaded.teams.is_empty());
        assert!(loaded.tasks.is_empty());
        assert!(loaded.leases.is_empty());
        assert!(loaded.task_results.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn rollout_point(point_id: &str, env_id: &str, verified: bool) -> RollbackPoint {
        RollbackPoint {
            point_id: point_id.into(),
            env_id: env_id.into(),
            artifact_digest: "sha256:artifact-v0".into(),
            version_label: "v0.9.0".into(),
            verified,
            verified_by: if verified { "qa-lead".into() } else { String::new() },
            verified_at_ms: if verified { 9_000 } else { 0 },
        }
    }

    fn rollout_plan(plan_id: &str, rollback_point_id: &str, env_id: &str) -> PlanRecord {
        PlanRecord {
            plan_id: plan_id.into(),
            organization: "org-alpha".into(),
            space_id: "space-proj".into(),
            env_id: env_id.into(),
            artifact_digest: "sha256:artifact-v1".into(),
            version_label: "v1.0.0".into(),
            change_diff: "diff --git a/app b/app".into(),
            submitted_by: "alice".into(),
            approved_by: String::new(),
            approved_at_ms: 0,
            approval_valid_until_ms: 0,
            rollback_point_id: rollback_point_id.into(),
            target_state: EnvState {
                env_id: env_id.into(),
                cluster: "cluster-a".into(),
                network: "net-a".into(),
                config: "cfg-v1".into(),
                storage: "storage-a".into(),
                database: "db-v1".into(),
            },
            device_group: "group-edge".into(),
            targets: vec!["d1".into(), "d2".into()],
            plan_digest: String::new(),
            state: PlanState::Draft,
        }
    }

    fn rollout_batch(
        batch_id: &str,
        plan_id: &str,
        env_id: &str,
        targets: Vec<&str>,
    ) -> BatchRecord {
        BatchRecord {
            batch_id: batch_id.into(),
            plan_id: plan_id.into(),
            env_id: env_id.into(),
            device_group: "group-edge".into(),
            targets: targets.into_iter().map(Into::into).collect(),
            attempt: 1,
            state: BatchState::Planned,
            reason: None,
        }
    }

    fn legacy_rollout_fixture() -> (FactoryStateSnapshot, BatchRecord, RolloutReceipt) {
        let mut snap = FactoryStateSnapshot::default();
        snap.rollouts
            .set_environment(EnvironmentRecord {
                env_id: "env-test".into(),
                organization: "org-alpha".into(),
                space_id: "space-proj".into(),
                name: "test".into(),
                stage: EnvStage::Test,
            })
            .unwrap();
        snap.rollouts
            .set_rollback_point(rollout_point("rp", "env-test", true))
            .unwrap();
        snap.rollouts
            .submit_plan(rollout_plan("p", "rp", "env-test"))
            .unwrap();
        snap.rollouts.approve_plan("p", "bob", 100, 2000).unwrap();
        let plan = &snap.rollouts.plans["p"];
        let batch = rollout_batch("b", "p", "env-test", vec!["d1"]);
        let receipt = RolloutReceipt {
            device_id: "d1".into(),
            batch_id: "b".into(),
            plan_digest: plan.plan_digest.clone(),
            artifact_digest: plan.artifact_digest.clone(),
            version: plan.version_label.clone(),
            attempt: 1,
            healthy: true,
            offline: false,
            at_ms: 200,
        };
        (snap, batch, receipt)
    }

    fn rollout_load(
        snap: &FactoryStateSnapshot,
        ops: &[FactoryWalOp],
        tail: &[u8],
    ) -> Result<FactoryStateSnapshot, WalLoadError> {
        let dir = std::env::temp_dir().join(format!(
            "rollout-legacy-{}-{:?}-{}",
            std::process::id(),
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("factory.state.json");
        std::fs::write(&path, serde_json::to_vec(snap).unwrap()).unwrap();
        let wal = FactoryWal::new(path, 100);
        let mut lines = Vec::new();
        for op in ops {
            serde_json::to_writer(&mut lines, op).unwrap();
            lines.push(b'\n');
        }
        lines.extend_from_slice(tail);
        std::fs::write(wal.wal_path(), lines).unwrap();
        let result = wal.load();
        std::fs::remove_dir_all(dir).unwrap();
        result
    }

    fn old_state(id: &str, state: BatchState) -> FactoryWalOp {
        FactoryWalOp::RolloutBatchState {
            batch_id: id.into(),
            state,
            reason: None,
        }
    }

    #[test]
    fn wal_rollout_terminal_tail_matches_snapshot() {
        let (snap, batch, good) = legacy_rollout_fixture();
        for rollback in [false, true] {
            let mut compacted = snap.clone();
            let mut ops = vec![
                FactoryWalOp::RolloutBatchCreate {
                    batch: batch.clone(),
                },
                old_state("b", BatchState::Active),
                FactoryWalOp::RolloutReceiptRecord {
                    receipt: good.clone(),
                },
                old_state("b", BatchState::Completed),
            ];
            for op in &ops {
                compacted.apply(op).unwrap();
            }
            if rollback {
                ops.push(old_state("b", BatchState::RolledBack));
                compacted.rollouts.batches.get_mut("b").unwrap().state = BatchState::RolledBack;
            } else {
                let bad = RolloutReceipt {
                    healthy: false,
                    ..good.clone()
                };
                ops.push(FactoryWalOp::RolloutReceiptRecord {
                    receipt: bad.clone(),
                });
                compacted.rollouts.receipts.push(bad);
            }
            let from_snapshot = rollout_load(&compacted, &[], b"").unwrap();
            let mut from_wal = rollout_load(&snap, &ops, b"").unwrap();
            assert_eq!(
                from_wal.rollouts, from_snapshot.rollouts,
                "rollback={rollback}"
            );
            assert!(from_wal
                .rollouts
                .start_batch(
                    rollout_batch("next", "p", "env-test", vec!["d2"]),
                    "exec",
                    300
                )
                .is_err());
            from_wal
                .rollouts
                .apply_rollback("p", "b", "ops", 301)
                .unwrap();
            assert_eq!(from_wal.rollouts.plans["p"].state, PlanState::RolledBack);
        }
    }

    #[test]
    fn wal_rollout_legacy_active_across_compaction_is_not_authority() {
        let (mut snap, batch, _) = legacy_rollout_fixture();
        snap.rollouts.create_batch(batch).unwrap();
        let active = [old_state("b", BatchState::Active)];
        let started = rollout_load(&snap, &active, b"").unwrap();
        assert_eq!(started.rollouts.batches["b"].state, BatchState::Active);
        for state in [BatchState::Frozen, BatchState::Paused] {
            let mut frozen = started.clone();
            frozen
                .rollouts
                .set_batch_state("b", state, Some("wait".into()))
                .unwrap();
            let mut restored = rollout_load(&frozen, &active, b"").unwrap();
            assert_eq!(restored.rollouts.batches, frozen.rollouts.batches);
            // 冻结后裸激活只增加恢复元数据；暂停恢复不会分配新编号。
            if state == BatchState::Frozen {
                frozen.rollouts.legacy_attempt_ceiling.insert("b".into(), 2);
            }
            assert_eq!(restored.rollouts, frozen.rollouts);
            restored.rollouts.activate_batch("b", "exec", 500).unwrap();
            assert_eq!(restored.rollouts.batches["b"].state, BatchState::Active);
        }
    }

    #[test]
    fn wal_rollout_legacy_parallel_batch_and_non_one_attempt_preserve_authorized_rollback() {
        let (snap, batch, _) = legacy_rollout_fixture();
        for attempt in [1, 2] {
            let mut next = rollout_batch("next", "p", "env-test", vec!["d2"]);
            next.attempt = attempt;
            let ops = vec![
                FactoryWalOp::RolloutBatchCreate {
                    batch: batch.clone(),
                },
                old_state("b", BatchState::Active),
                old_state("b", BatchState::Frozen),
                FactoryWalOp::RolloutBatchCreate { batch: next },
                old_state("next", BatchState::Active),
                FactoryWalOp::RolloutRollback {
                    plan_id: "p".into(),
                    batch_id: "next".into(),
                    authorized_by: "ops".into(),
                    at_ms: 500,
                },
            ];
            let restored = rollout_load(&snap, &ops, b"").unwrap();
            assert_eq!(restored.rollouts.plans["p"].state, PlanState::RolledBack);
            assert_eq!(restored.rollouts.batches["next"].attempt, attempt);
            assert!(restored
                .rollouts
                .batches
                .values()
                .all(|b| b.state == BatchState::RolledBack));
            assert_eq!(
                rollout_load(&restored, &[], b"").unwrap().rollouts,
                restored.rollouts
            );
        }
    }

    #[test]
    fn wal_rollout_unreadable_or_unapplicable_rollback_stops_recovery() {
        let (snap, _, _) = legacy_rollout_fixture();
        for line in [
            br#"{"RolloutRollback":{"plan_id":"p"}}"#.as_slice(),
            br#" {"RolloutRollback":{ "#.as_slice(),
        ] {
            assert!(rollout_load(&snap, &[], line).is_err());
        }
        let missing = FactoryWalOp::RolloutRollback {
            plan_id: "p".into(),
            batch_id: "none".into(),
            authorized_by: "ops".into(),
            at_ms: 500,
        };
        assert!(rollout_load(&snap, &[missing], b"").is_err());
    }

    #[test]
    fn wal_rollout_mixed_legacy_and_authorized_retry_restore_after_second_restart() {
        let (snap, batch, _) = legacy_rollout_fixture();
        let mut ops = vec![
            FactoryWalOp::RolloutBatchCreate { batch },
            old_state("b", BatchState::Active),
            old_state("b", BatchState::Completed),
            FactoryWalOp::ProvenanceToolRegister(crate::provenance::ToolIdentity {
                vendor: "acme".into(),
                tool_id: "builder".into(),
                version: "2.0".into(),
            }),
            FactoryWalOp::EventRegister {
                subscriber: "sub".into(),
                prior: snap.events.retention_checkpoint().to_owned(),
                registration: EventSubscription::new("sub", "bob".into(), "org-alpha".into(), 0, "test-nonce".into()).unwrap(),
            },
        ];
        let mut live = rollout_load(&snap, &ops, b"").unwrap();
        assert_eq!(live.rollouts.batches["b"].state, BatchState::Frozen);
        assert_ne!(live.events, snap.events);
        assert_ne!(live.provenance, snap.provenance);
        let activate = FactoryWalOp::RolloutBatchActivate {
            batch_id: "b".into(),
            executor: "exec".into(),
            at_ms: 300,
        };
        live.apply(&activate).unwrap();
        ops.push(activate);
        assert_eq!(rollout_load(&snap, &ops, b"").unwrap(), live);
    }

    #[test]
    fn wal_rollout_old_rollback_preserves_authorizer_on_siblings() {
        let (mut snap, batch, _) = legacy_rollout_fixture();
        snap.rollouts.create_batch(batch).unwrap();
        snap.rollouts
            .set_batch_state("b", BatchState::Frozen, None)
            .unwrap();
        let mut next = rollout_batch("next", "p", "env-test", vec!["d2"]);
        next.state = BatchState::Active;
        snap.rollouts.batches.insert("next".into(), next);
        let ops = [FactoryWalOp::RolloutRollback {
            plan_id: "p".into(),
            batch_id: "next".into(),
            authorized_by: "ops".into(),
            at_ms: 500,
        }];
        let from_wal = rollout_load(&snap, &ops, b"").unwrap();
        snap.rollouts.plans.get_mut("p").unwrap().state = PlanState::RolledBack;
        let old = snap.rollouts.batches.get_mut("next").unwrap();
        old.state = BatchState::RolledBack;
        old.reason = Some("rollback: ops".into());
        let compacted = rollout_load(&snap, &[], b"").unwrap();
        assert_eq!(
            compacted.rollouts.batches["b"],
            from_wal.rollouts.batches["b"]
        );
    }

    #[test]
    fn wal_rollout_preloaded_retry_replay_is_quarantined_but_new_observation_survives() {
        let (mut snap, batch, mut staged) = legacy_rollout_fixture();
        snap.rollouts.create_batch(batch).unwrap();
        snap.rollouts
            .set_batch_state("b", BatchState::Frozen, None)
            .unwrap();
        staged.attempt = 2;
        staged.at_ms = 420;
        let mut ops = vec![
            FactoryWalOp::RolloutReceiptAssess {
                receipt: staged.clone(),
                at_ms: 250,
            },
            FactoryWalOp::RolloutBatchActivate {
                batch_id: "b".into(),
                executor: "exec".into(),
                at_ms: 400,
            },
            FactoryWalOp::RolloutReceiptAssess {
                receipt: staged.clone(),
                at_ms: 450,
            },
        ];
        let mut live = rollout_load(&snap, &ops, b"").unwrap();
        assert_eq!(live.rollouts.pending_receipts, vec![staged.clone()]);
        assert!(live.rollouts.receipts.is_empty());
        assert_eq!(live.rollouts.batches["b"].state, BatchState::Active);
        let fresh = RolloutReceipt {
            at_ms: 460,
            ..staged
        };
        let op = FactoryWalOp::RolloutReceiptAssess {
            receipt: fresh.clone(),
            at_ms: 470,
        };
        live.apply(&op).unwrap();
        ops.push(op);
        assert_eq!(live.rollouts.batches["b"].state, BatchState::Completed);
        assert_eq!(live.rollouts.receipts, vec![fresh]);
        assert_eq!(rollout_load(&live, &[], b"").unwrap(), live);
        assert_eq!(rollout_load(&snap, &ops, b"").unwrap(), live);
    }

    #[test]
    fn wal_rollout_legacy_unobserved_retry_reserves_its_number_across_compaction() {
        let (mut first, batch, mut failed) = legacy_rollout_fixture();
        first.rollouts.create_batch(batch).unwrap();
        first.rollouts.activate_batch("b", "exec", 150).unwrap();
        failed.healthy = false;
        first.rollouts.assess_receipt(failed.clone(), 200).unwrap();
        let mut second = first.clone();
        let frozen = second.rollouts.batches.get_mut("b").unwrap();
        frozen.attempt = 2;
        frozen.reason = Some("manual".into());
        let tail = [
            old_state("b", BatchState::Active),
            FactoryWalOp::RolloutBatchState {
                batch_id: "b".into(),
                state: BatchState::Frozen,
                reason: Some("manual".into()),
            },
        ];
        let active_only = rollout_load(&first, &tail[..1], b"").unwrap();
        assert_eq!(active_only.rollouts.batches, first.rollouts.batches);
        assert_eq!(active_only.rollouts.receipts, first.rollouts.receipts);
        let mut from_tail = rollout_load(&first, &tail, b"").unwrap();
        let mut compacted = rollout_load(&second, &[], b"").unwrap();
        let mut split = rollout_load(&active_only, &tail[1..], b"").unwrap();
        assert_eq!(from_tail.rollouts, compacted.rollouts);
        assert_eq!(split.rollouts, compacted.rollouts);
        let late = RolloutReceipt {
            attempt: 2,
            offline: true,
            at_ms: 300,
            ..failed.clone()
        };
        for restored in [&mut from_tail, &mut compacted, &mut split] {
            assert_eq!(restored.rollouts.batches["b"].state, BatchState::Frozen);
            restored.rollouts.activate_batch("b", "exec", 400).unwrap();
            assert_eq!(restored.rollouts.batches["b"].attempt, 3);
            let before = restored.rollouts.clone();
            assert!(restored.rollouts.assess_receipt(late.clone(), 450).is_err());
            assert_eq!(restored.rollouts, before);
            assert_eq!(restored.rollouts.receipts, vec![failed.clone()]);
        }
        assert_eq!(from_tail.rollouts, compacted.rollouts);
        assert_eq!(split.rollouts, compacted.rollouts);
    }

    #[test]
    fn wal_rollout_legacy_unobserved_retry_upper_bound_survives_restart() {
        let (mut first, batch, _) = legacy_rollout_fixture();
        first.rollouts.create_batch(batch).unwrap();
        first
            .rollouts
            .set_batch_state("b", BatchState::Frozen, Some("offline".into()))
            .unwrap();
        let tail = [
            old_state("b", BatchState::Active),
            old_state("b", BatchState::Active),
            old_state("b", BatchState::Frozen),
            old_state("b", BatchState::Active),
        ];
        for (count, expected) in [(1, 3), (2, 3), (3, 3), (4, 4)] {
            let upgraded = rollout_load(&first, &tail[..count], b"").unwrap();
            let mut restored = rollout_load(&upgraded, &[], b"").unwrap();
            let before = restored.rollouts.clone();
            assert!(restored.rollouts.activate_batch("b", "bob", 400).is_err());
            assert_eq!(restored.rollouts, before);
            restored.rollouts.activate_batch("b", "exec", 400).unwrap();
            assert_eq!(
                restored.rollouts.batches["b"].attempt, expected,
                "prefix={count}"
            );
            let mut ops = tail[..count].to_vec();
            ops.push(FactoryWalOp::RolloutBatchActivate {
                batch_id: "b".into(),
                executor: "exec".into(),
                at_ms: 400,
            });
            assert_eq!(rollout_load(&first, &ops, b"").unwrap(), restored);
        }
        // 已保留最大编号时，正式授权也不能回绕或消耗上界。
        first.rollouts.batches.get_mut("b").unwrap().attempt = u32::MAX - 1;
        let mut full = rollout_load(&first, &tail[..1], b"").unwrap();
        let before = full.clone();
        assert!(full.rollouts.activate_batch("b", "exec", 400).is_err());
        assert_eq!(full, before);
    }

    #[test]
    fn wal_rollout_legacy_observed_retry_never_reuses_an_attempt() {
        let (mut first, batch, mut failed) = legacy_rollout_fixture();
        first.rollouts.create_batch(batch).unwrap();
        first.rollouts.activate_batch("b", "exec", 150).unwrap();
        failed.healthy = false;
        first.rollouts.assess_receipt(failed.clone(), 200).unwrap();
        failed.attempt = 2;
        failed.at_ms = 300;
        let mut second = first.clone();
        second.rollouts.batches.get_mut("b").unwrap().attempt = 2;
        second.rollouts.receipts.push(failed.clone());
        let tail = [
            old_state("b", BatchState::Active),
            FactoryWalOp::RolloutReceiptRecord {
                receipt: failed.clone(),
            },
            FactoryWalOp::RolloutBatchState {
                batch_id: "b".into(),
                state: BatchState::Frozen,
                reason: Some("failed: d1".into()),
            },
        ];
        let mut from_tail = rollout_load(&first, &tail, b"").unwrap();
        let mut compacted = rollout_load(&second, &[], b"").unwrap();
        for restored in [&mut from_tail, &mut compacted] {
            assert_eq!(restored.rollouts.batches["b"].state, BatchState::Frozen);
            restored.rollouts.activate_batch("b", "exec", 400).unwrap();
            assert_eq!(restored.rollouts.batches["b"].attempt, 3);
            assert!(restored.rollouts.receipts.contains(&failed));
            assert_eq!(restored.rollouts.receipts.len(), 2);
        }
        assert_eq!(from_tail.rollouts, compacted.rollouts);
    }

    #[test]
    fn wal_rollout_legacy_pending_healthy_packet_cannot_establish_retry_success() {
        let (mut first, batch, mut good) = legacy_rollout_fixture();
        first.rollouts.create_batch(batch).unwrap();
        first
            .rollouts
            .set_batch_state("b", BatchState::Frozen, None)
            .unwrap();
        good.attempt = 2;
        let ops = [
            old_state("b", BatchState::Active),
            FactoryWalOp::RolloutReceiptRecord {
                receipt: good.clone(),
            },
        ];
        let mut restored = rollout_load(&first, &ops, b"").unwrap();
        assert_eq!(restored.rollouts.batches["b"].state, BatchState::Frozen);
        restored.rollouts.activate_batch("b", "exec", 400).unwrap();
        assert_eq!(restored.rollouts.batches["b"].attempt, 3);
        assert!(restored.rollouts.pending_receipts.contains(&good));
        assert!(restored.rollouts.assess_receipt(good, 500).is_err());
    }

    #[test]
    fn wal_rollout_legacy_duplicate_creation_cannot_thaw_a_batch() {
        let dir = std::env::temp_dir().join(format!(
            "rongos-fwal-rollout-duplicate-{}-{}",
            std::process::id(),
            crate::workflow::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let wal = FactoryWal::new(dir.join("factory.state.json"), 100);
        let mut snap = FactoryStateSnapshot::default();
        let batch = rollout_batch("b", "p", "env-test", vec!["d1"]);
        snap.rollouts
            .set_rollback_point(rollout_point("rp", "env-test", true))
            .unwrap();
        snap.rollouts
            .submit_plan(rollout_plan("p", "rp", "env-test"))
            .unwrap();
        snap.rollouts.approve_plan("p", "bob", 100, 2_000).unwrap();
        snap.rollouts.create_batch(batch.clone()).unwrap();
        snap.rollouts
            .set_batch_state("b", BatchState::Frozen, Some("offline".into()))
            .unwrap();
        std::fs::write(
            dir.join("factory.state.json"),
            serde_json::to_vec(&snap).unwrap(),
        )
        .unwrap();
        let mut lines = String::new();
        for op in [
            FactoryWalOp::RolloutBatchCreate { batch },
            FactoryWalOp::RolloutBatchState {
                batch_id: "b".into(),
                state: BatchState::Active,
                reason: None,
            },
        ] {
            lines.push_str(&serde_json::to_string(&op).unwrap());
            lines.push('\n');
        }
        std::fs::write(wal.wal_path(), lines).unwrap();
        let restored = wal.load().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(restored.rollouts.batches["b"], snap.rollouts.batches["b"]);
    }

    #[test]
    fn wal_rollout_ops_round_trip_and_apply_idempotent() {
        use crate::rollout::plan_digest_of;

        let plan = rollout_plan("plan-1", "rp-1", "env-test");
        let digest = plan_digest_of(&plan);
        let ops = vec![
            FactoryWalOp::RolloutEnvironmentSet {
                env: EnvironmentRecord {
                    env_id: "env-test".into(),
                    organization: "org-alpha".into(),
                    space_id: "space-proj".into(),
                    name: "测试环境".into(),
                    stage: EnvStage::Test,
                },
            },
            FactoryWalOp::RolloutRollbackPointSet {
                point: rollout_point("rp-1", "env-test", true),
            },
            FactoryWalOp::RolloutPlanSubmit { plan: plan.clone() },
            FactoryWalOp::RolloutPlanApprove {
                plan_id: "plan-1".into(),
                approver: "bob".into(),
                approved_at_ms: 100,
                valid_until_ms: 2_000,
            },
            FactoryWalOp::RolloutBatchCreate {
                batch: rollout_batch("batch-1", "plan-1", "env-test", vec!["d1", "d2"]),
            },
            FactoryWalOp::RolloutBatchState {
                batch_id: "batch-1".into(),
                state: BatchState::Active,
                reason: None,
            },
            FactoryWalOp::RolloutReceiptRecord {
                receipt: RolloutReceipt {
                    device_id: "d1".into(),
                    batch_id: "batch-1".into(),
                    plan_digest: digest.clone(),
                    artifact_digest: plan.artifact_digest.clone(),
                    attempt: 1,
                    healthy: true,
                    offline: false,
                    version: "v1.0.0".into(),
                    at_ms: 300,
                },
            },
            FactoryWalOp::RolloutRollback {
                plan_id: "plan-1".into(),
                batch_id: "batch-1".into(),
                authorized_by: "ops-lead".into(),
                at_ms: 400,
            },
        ];

        for op in &ops {
            let json = serde_json::to_string(op).unwrap();
            let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
            assert_eq!(format!("{back:?}"), format!("{op:?}"), "WAL 记录往返必须稳定");
        }

        let mut snap = FactoryStateSnapshot::default();
        for (idx, op) in ops.iter().enumerate() {
            snap.apply(op).unwrap_or_else(|e| panic!("op {idx} 应可应用: {e}"));
        }
        assert_eq!(snap.rollouts.environments["env-test"].stage, EnvStage::Test);
        assert_eq!(
            snap.rollouts.rollback_points["rp-1"],
            rollout_point("rp-1", "env-test", true)
        );
        assert_eq!(snap.rollouts.plans["plan-1"].plan_digest, digest, "store 重算摘要");
        assert_eq!(snap.rollouts.plans["plan-1"].approved_by, "bob");
        assert_eq!(snap.rollouts.plans["plan-1"].state, PlanState::RolledBack);
        assert_eq!(snap.rollouts.batches["batch-1"].state, BatchState::RolledBack);
        assert_eq!(
            snap.rollouts.batches["batch-1"].reason.as_deref(),
            Some("rollback: ops-lead")
        );
        assert_eq!(snap.rollouts.receipts.len(), 1);

        // 幂等重放：重复 plan submit / batch create / receipt / 已回滚的 rollback
        let before = snap.clone();
        for idx in [2usize, 4, 6, 7] {
            snap.apply(&ops[idx])
                .unwrap_or_else(|e| panic!("幂等重放 op {idx} 应可应用: {e}"));
        }
        assert_eq!(snap, before, "幂等 op 重放不得改变状态");

        // 完整 WAL 文件重放与直接落账一致
        let dir = std::env::temp_dir().join(format!("rongos-fwal-rollout-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");
        let wal = FactoryWal::new(snap_path.clone(), 100);
        let mut lines = String::new();
        for op in &ops {
            lines.push_str(&serde_json::to_string(op).unwrap());
            lines.push('\n');
        }
        std::fs::write(wal.wal_path(), lines).unwrap();
        let loaded = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(loaded, snap, "WAL 重放结果必须与直接落账一致");

        // Frozen → Active 为回滚复测后重投同批次：attempt + 1
        snap.apply(&FactoryWalOp::RolloutPlanSubmit {
            plan: rollout_plan("plan-2", "rp-1", "env-test"),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutPlanApprove {
            plan_id: "plan-2".into(),
            approver: "bob".into(),
            approved_at_ms: 100,
            valid_until_ms: 2_000,
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutBatchCreate {
            batch: rollout_batch("batch-2", "plan-2", "env-test", vec!["d1"]),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutBatchState {
            batch_id: "batch-2".into(),
            state: BatchState::Frozen,
            reason: Some("offline: d1".into()),
        })
        .unwrap();
        assert_eq!(snap.rollouts.batches["batch-2"].attempt, 1);
        let before = snap.clone();
        assert!(snap.apply(&old_state("batch-2", BatchState::Active)).is_err());
        assert_eq!(snap, before);
        snap.apply(&FactoryWalOp::RolloutBatchActivate {
            batch_id: "batch-2".into(), executor: "exec".into(), at_ms: 300,
        }).unwrap();
        let retried = &snap.rollouts.batches["batch-2"];
        assert_eq!(retried.state, BatchState::Active);
        assert_eq!(retried.attempt, 2, "冻结后重投同批次 attempt 必须 +1");
        assert!(retried.reason.is_none());

        let before = snap.clone();
        assert!(snap.apply(&FactoryWalOp::RolloutBatchState {
            batch_id: "batch-2".into(), state: BatchState::Completed, reason: None,
        }).is_err(), "无回执不得直置 Completed");
        assert_eq!(snap, before);
        let plan = &snap.rollouts.plans["plan-2"];
        snap.apply(&FactoryWalOp::RolloutReceiptRecord {
            receipt: RolloutReceipt {
                device_id: "d1".into(), batch_id: "batch-2".into(),
                plan_digest: plan.plan_digest.clone(), artifact_digest: plan.artifact_digest.clone(),
                attempt: 2, healthy: true, offline: false, version: plan.version_label.clone(), at_ms: 400,
            },
        }).unwrap();

        // Completed 可回滚；Completed → Active 非法迁移拒绝
        snap.apply(&FactoryWalOp::RolloutBatchState {
            batch_id: "batch-2".into(),
            state: BatchState::Completed,
            reason: None,
        })
        .unwrap();
        assert_eq!(snap.rollouts.batches["batch-2"].state, BatchState::Completed);
        let err = snap
            .apply(&FactoryWalOp::RolloutBatchState {
                batch_id: "batch-2".into(),
                state: BatchState::Active,
                reason: None,
            })
            .unwrap_err();
        assert!(err.contains("state"), "{err}");
        assert_eq!(snap.rollouts.batches["batch-2"].state, BatchState::Completed);

        snap.apply(&FactoryWalOp::RolloutRollback {
            plan_id: "plan-2".into(),
            batch_id: "batch-2".into(),
            authorized_by: "ops-lead".into(),
            at_ms: 500,
        })
        .unwrap();
        assert_eq!(snap.rollouts.plans["plan-2"].state, PlanState::RolledBack);
        assert_eq!(snap.rollouts.batches["batch-2"].state, BatchState::RolledBack);
        assert_eq!(
            snap.rollouts.batches["batch-2"].reason.as_deref(),
            Some("rollback: ops-lead")
        );
        let rolled_back = snap.rollouts.batches["batch-2"].clone();
        snap.apply(&FactoryWalOp::RolloutRollback {
            plan_id: "plan-2".into(),
            batch_id: "batch-2".into(),
            authorized_by: "ops-lead".into(),
            at_ms: 600,
        })
        .unwrap();
        assert_eq!(snap.rollouts.batches["batch-2"], rolled_back, "重复回滚幂等");

        // RolledBack 为终态：任何迁移拒绝
        for state in [BatchState::Active, BatchState::Paused, BatchState::Frozen] {
            assert!(
                snap.apply(&FactoryWalOp::RolloutBatchState {
                    batch_id: "batch-2".into(),
                    state,
                    reason: None,
                })
                .is_err(),
                "RolledBack → {state:?} 必须拒绝"
            );
        }

        // 回滚需已验证回退点
        snap.apply(&FactoryWalOp::RolloutRollbackPointSet {
            point: rollout_point("rp-unverified", "env-test", false),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutPlanSubmit {
            plan: rollout_plan("plan-3", "rp-unverified", "env-test"),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutPlanApprove {
            plan_id: "plan-3".into(),
            approver: "bob".into(),
            approved_at_ms: 100,
            valid_until_ms: 2_000,
        })
        .unwrap();
        let before = snap.clone();
        assert!(snap.apply(&FactoryWalOp::RolloutBatchCreate {
            batch: rollout_batch("batch-3", "plan-3", "env-test", vec!["d1"]),
        }).is_err());
        assert_eq!(snap, before);
        snap.apply(&FactoryWalOp::RolloutRollbackPointSet {
            point: rollout_point("rp-unverified", "env-test", true),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutBatchCreate {
            batch: rollout_batch("batch-3", "plan-3", "env-test", vec!["d1"]),
        })
        .unwrap();
        snap.apply(&FactoryWalOp::RolloutBatchState {
            batch_id: "batch-3".into(),
            state: BatchState::Active,
            reason: None,
        })
        .unwrap();
        // 建批时有效，回退前撤销验真，保留原回退拒绝断言。
        snap.apply(&FactoryWalOp::RolloutRollbackPointSet {
            point: rollout_point("rp-unverified", "env-test", false),
        })
        .unwrap();
        let err = snap
            .apply(&FactoryWalOp::RolloutRollback {
                plan_id: "plan-3".into(),
                batch_id: "batch-3".into(),
                authorized_by: "ops-lead".into(),
                at_ms: 700,
            })
            .unwrap_err();
        assert!(err.contains("rollback-point"), "{err}");
        assert_eq!(snap.rollouts.batches["batch-3"].state, BatchState::Active);
        assert_eq!(snap.rollouts.plans["plan-3"].state, PlanState::Executing);

        // 旧快照（无 rollouts 字段）兼容
        let mut value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(value.get("rollouts").is_some(), "快照必须序列化 rollouts");
        value.as_object_mut().unwrap().remove("rollouts");
        let old: FactoryStateSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(old.rollouts, RolloutStore::default());

        let old_dir =
            std::env::temp_dir().join(format!("rongos-fwal-rollout-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&old_dir);
        std::fs::create_dir_all(&old_dir).unwrap();
        let old_snap_path = old_dir.join("factory.state.json");
        let mut old_value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        old_value.as_object_mut().unwrap().remove("rollouts");
        std::fs::write(&old_snap_path, serde_json::to_string(&old_value).unwrap()).unwrap();
        let loaded = FactoryWal::new(old_snap_path, 100)
            .load()
            .expect("旧快照无 rollouts 字段必须可加载");
        assert!(loaded.rollouts.environments.is_empty());
        assert!(loaded.rollouts.plans.is_empty());
        assert!(loaded.rollouts.receipts.is_empty());
        let _ = std::fs::remove_dir_all(&old_dir);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_incident_ops_round_trip_and_apply_idempotent() {
        use crate::incident::{
            CandidateCause, EvidenceKind, FixRecord, IncidentEvent, IncidentEvidence,
            IncidentReport, KnowledgeEntry, TimelineEntry,
        };
        use crate::tickets::{TicketParty, TicketStatus};

        let ticket = Ticket {
            id: "tk-1".into(),
            space_id: "space-proj".into(),
            reporter: "user".into(),
            reporter_party: TicketParty::EndUser,
            title: "边缘节点故障".into(),
            detail: "心跳超时".into(),
            status: TicketStatus::Open,
        };
        let ev1 = IncidentEvidence {
            evidence_id: "ev-1".into(),
            kind: EvidenceKind::Alert,
            ref_id: "alert-1".into(),
            summary: "告警带出 v1 -> v2 发布差异".into(),
            at_ms: 1000,
        };
        let ev2 = IncidentEvidence {
            evidence_id: "ev-2".into(),
            kind: EvidenceKind::Log,
            ref_id: "/var/log/agent.log:42".into(),
            summary: "重试耗尽".into(),
            at_ms: 1100,
        };
        let incident = IncidentEvent {
            incident_id: "inc-1".into(),
            organization: "org-alpha".into(),
            space_id: "space-proj".into(),
            ticket_id: "tk-1".into(),
            release_id: "rel-1".into(),
            version_diff: "v1 -> v2".into(),
            affected_services: vec!["svc-a".into()],
            recovery_attempts: 0,
            recovery_succeeded: false,
            created_at_ms: 1000,
            evidence: vec![ev1.clone()],
            timeline: vec![],
        };
        let report = IncidentReport {
            report_id: "rep-1".into(),
            incident_id: "inc-1".into(),
            reported_by: "ops".into(),
            evidence_refs: vec!["ev-1".into(), "ev-2".into()],
            candidate_causes: vec![CandidateCause {
                cause: "配置漂移".into(),
                confidence: 70,
                evidence_refs: vec!["ev-1".into()],
            }],
            recap: "回退并复测".into(),
            at_ms: 1400,
        };
        let fix = FixRecord {
            fix_id: "fix-1".into(),
            incident_id: "inc-1".into(),
            version_label: "v2.0.1".into(),
            artifact_digest: "sha256:fix".into(),
            submitted_by: "dev".into(),
            reviewed: false,
            reviewed_by: String::new(),
            review_accepted: false,
            reviewed_at_ms: 0,
        };
        let entry = KnowledgeEntry {
            entry_id: "kn-1".into(),
            incident_id: "inc-1".into(),
            fix_id: "fix-1".into(),
            title: "回退并复测".into(),
            handling_steps: vec!["停止扩批".into(), "授权回退".into()],
            published_by: "dev".into(),
            at_ms: 1800,
        };
        let timeline_reported = TimelineEntry { stage: "reported".into(), at_ms: 1000 };
        let timeline_triaged = TimelineEntry { stage: "triaged".into(), at_ms: 1600 };
        let ops = vec![
            FactoryWalOp::TicketOpen(ticket.clone()),
            FactoryWalOp::IncidentOpen { incident: incident.clone() },
            FactoryWalOp::IncidentEvidenceAdd {
                incident_id: "inc-1".into(),
                evidence: ev2.clone(),
            },
            FactoryWalOp::IncidentReportRecord { report: report.clone() },
            FactoryWalOp::IncidentRecoveryRecord {
                incident_id: "inc-1".into(),
                attempt: 1,
                succeeded: false,
            },
            FactoryWalOp::IncidentFixRegister { fix: fix.clone() },
            FactoryWalOp::IncidentFixReview {
                fix_id: "fix-1".into(),
                reviewer: "user".into(),
                accepted: true,
                at_ms: 500,
            },
            FactoryWalOp::IncidentKnowledgePublish { entry: entry.clone() },
            FactoryWalOp::IncidentTimelineRecord {
                incident_id: "inc-1".into(),
                entry: timeline_reported.clone(),
            },
            FactoryWalOp::IncidentTimelineRecord {
                incident_id: "inc-1".into(),
                entry: timeline_triaged.clone(),
            },
        ];
        for op in &ops {
            let json = serde_json::to_string(op).unwrap();
            let back: FactoryWalOp = serde_json::from_str(&json).unwrap();
            assert_eq!(format!("{back:?}"), format!("{op:?}"), "incident WAL 记录往返必须稳定");
        }

        let mut snap = FactoryStateSnapshot::default();
        for (idx, op) in ops.iter().enumerate() {
            snap.apply(op).unwrap_or_else(|e| panic!("op {idx} 应可应用: {e}"));
        }
        assert_eq!(snap.incidents.incidents["inc-1"].evidence.len(), 2);
        assert!(snap.incidents.reports.contains_key("rep-1"));
        assert_eq!(snap.incidents.incidents["inc-1"].recovery_attempts, 1);
        assert!(!snap.incidents.incidents["inc-1"].recovery_succeeded);
        assert!(snap.incidents.fixes["fix-1"].reviewed);
        assert!(snap.incidents.fixes["fix-1"].review_accepted);
        assert_eq!(snap.incidents.fixes["fix-1"].reviewed_by, "user");
        assert_eq!(snap.incidents.knowledge["kn-1"], entry);
        assert_eq!(snap.incidents.incidents["inc-1"].timeline.len(), 2);

        // 幂等重放：open / 同内容 evidence / report / 同 attempt recovery / fix / 同结果 review / knowledge / 末项 timeline
        let before = snap.clone();
        for idx in [1usize, 2, 3, 4, 5, 6, 7, 9] {
            snap.apply(&ops[idx])
                .unwrap_or_else(|e| panic!("幂等重放 op {idx} 应可应用: {e}"));
        }
        assert_eq!(snap, before, "幂等 op 重放不得改变状态");

        // 非法迁移：recovery 乱序拒绝
        let err = snap
            .apply(&FactoryWalOp::IncidentRecoveryRecord {
                incident_id: "inc-1".into(),
                attempt: 3,
                succeeded: false,
            })
            .unwrap_err();
        assert!(err.contains("recovery-attempt"), "{err}");
        // 自审拒绝（review 非受审者）与未知 fix
        let err = snap
            .apply(&FactoryWalOp::IncidentFixReview {
                fix_id: "fix-1".into(),
                reviewer: "dev".into(),
                accepted: true,
                at_ms: 600,
            })
            .unwrap_err();
        assert!(err.contains("separation"), "{err}");
        let err = snap
            .apply(&FactoryWalOp::IncidentFixReview {
                fix_id: "fix-missing".into(),
                reviewer: "user".into(),
                accepted: true,
                at_ms: 600,
            })
            .unwrap_err();
        assert!(err.contains("fix"), "{err}");
        // 未复核修复版本入知识库拒绝
        snap.apply(&FactoryWalOp::IncidentFixRegister {
            fix: FixRecord {
                fix_id: "fix-2".into(),
                incident_id: "inc-1".into(),
                version_label: "v2.0.2".into(),
                artifact_digest: "sha256:fix2".into(),
                submitted_by: "dev".into(),
                reviewed: false,
                reviewed_by: String::new(),
                review_accepted: false,
                reviewed_at_ms: 0,
            },
        })
        .unwrap();
        let err = snap
            .apply(&FactoryWalOp::IncidentKnowledgePublish {
                entry: KnowledgeEntry {
                    entry_id: "kn-2".into(),
                    incident_id: "inc-1".into(),
                    fix_id: "fix-2".into(),
                    title: "t".into(),
                    handling_steps: vec!["s".into()],
                    published_by: "dev".into(),
                    at_ms: 1900,
                },
            })
            .unwrap_err();
        assert!(err.contains("user-review"), "{err}");

        // 旧快照（无 incidents 字段）兼容
        let mut value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        assert!(value.get("incidents").is_some(), "快照必须序列化 incidents");
        value.as_object_mut().unwrap().remove("incidents");
        let old: FactoryStateSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(old.incidents, crate::incident::IncidentStore::default());
        let old_dir =
            std::env::temp_dir().join(format!("rongos-fwal-incident-old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&old_dir);
        std::fs::create_dir_all(&old_dir).unwrap();
        let old_snap_path = old_dir.join("factory.state.json");
        let mut old_value = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        old_value.as_object_mut().unwrap().remove("incidents");
        std::fs::write(&old_snap_path, serde_json::to_string(&old_value).unwrap()).unwrap();
        let loaded = FactoryWal::new(old_snap_path, 100)
            .load()
            .expect("旧快照无 incidents 字段必须可加载");
        assert!(loaded.incidents.incidents.is_empty());
        assert!(loaded.incidents.reports.is_empty());
        assert!(loaded.incidents.fixes.is_empty());
        assert!(loaded.incidents.knowledge.is_empty());
        let _ = std::fs::remove_dir_all(&old_dir);
    }
}
