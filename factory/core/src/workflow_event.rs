//! 07.2 业务事件（数据交换总线的投递单元）：事件记录、规范化摘要、已提交事件的
//! 对外日志（outbox）、订阅侧乱序缓冲与 `apply_once` 幂等接入。
//!
//! - 事件字段：组织、空间、工单（模板实例）、步骤、尝试号、制品摘要、事件 ID（唯一）、
//!   因果 ID（前驱事件 ID，可空 = 无前驱）。
//! - 摘要来自规范化的原始业务输入（字段按固定顺序的规范 JSON 编码，字节确定），
//!   排除传输重试时间等每次投递都会变化的字段（Task 1 契约，`event_receipt::apply_once`
//!   的输入由接收端计算，发送端不得自带摘要）。
//! - 幂等键 = 组织 + 工单 + 步骤 + 尝试号。同键同摘要重投回放原结果（审计标签
//!   `replayed`）、同键异文拒绝（`digest-conflict`）、新键写入；成功路径沿用 07.1
//!   引擎的 `template-join` 等归档标签（含 join）。
//! - 对外事件日志（outbox）按提交顺序编全局序号（seq = 1..，只增不减），订阅面按
//!   游标增量拉取，永不接触 WAL 物理文件。
//! - 07.3 保留水位：订阅者经 `confirm` 确认游标，水位 = 全部订阅者已确认游标的
//!   最小值，水位前的已确认事件从日志裁剪（快照瘦身）；回执索引（幂等键判重）、
//!   事件 ID 索引与工单因果链索引保留，裁剪不破坏判重与因果。
//! - 订阅侧乱序先等前驱：因果前驱未提交的事件持留（不投递），前驱就绪后按序补投；
//!   持留是传输层状态（不落盘），重启后由上游按至少一次语义重投，幂等由回执兜底。

use crate::event_receipt::apply_once;
use crate::ids::is_safe_id;
use crate::space::{SpaceKind, SpaceStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 07.2 归档标签：事件重投判定的检索类别，逐字写在 `GovernanceAudit.reason` 开头，
/// 证据脚本按标签检索审计 JSONL。成功路径沿用 07.1 的 `template-join` 等标签（含 join）。
/// - `replayed`：同幂等键同摘要的重投/延迟投递，回放原结果
/// - `digest-conflict`：同幂等键异文，冲突事件拒绝
pub const AUDIT_LABEL_EVENT_REPLAYED: &str = "replayed";
pub const AUDIT_LABEL_EVENT_DIGEST_CONFLICT: &str = "digest-conflict";

/// 事件 ID 与因果 ID 的最大字节数（内部派发的事件 ID = 实例 + 步骤 + 尝试号，可达 140 字节）
pub const MAX_EVENT_ID_BYTES: usize = 160;
/// 摘要的最大字节数（规范化输入的编码上限）
pub const MAX_EVENT_DIGEST_BYTES: usize = 4096;
/// 原始业务输入的最大字节数
pub const MAX_EVENT_PAYLOAD_BYTES: usize = 2048;
/// 订阅面单次拉取的默认与最大条数（limit 为 0 时取默认，超上限按上限截断）
pub const DEFAULT_EVENT_PULL_LIMIT: usize = 64;
pub const MAX_EVENT_PULL_LIMIT: usize = 256;

/// 事件幂等键：组织 + 工单 + 步骤 + 尝试号（`apply_once` 的查询键）。
/// serde 映射为规范字符串 `组织@工单:步骤:尝试号`（四个字段的字符集都不含
/// '@' 与 ':'，编码无歧义）——快照里它是 BTreeMap 的键，JSON 键必须是字符串。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(into = "String", try_from = "String")]
pub struct EventKey {
    pub organization: String,
    pub workflow_id: String,
    pub step: String,
    pub attempt: u32,
}

impl EventKey {
    fn canonical(&self) -> String {
        format!("{}@{}:{}:{}", self.organization, self.workflow_id, self.step, self.attempt)
    }

    fn parse(s: &str) -> Result<Self, String> {
        let (organization, rest) = s.split_once('@').ok_or_else(|| "幂等键缺组织段".to_string())?;
        let (workflow_id, rest) = rest.split_once(':').ok_or_else(|| "幂等键缺工单段".to_string())?;
        let (step, attempt) = rest.split_once(':').ok_or_else(|| "幂等键缺步骤段".to_string())?;
        let attempt = attempt.parse::<u32>().map_err(|_| "幂等键尝试号非法".to_string())?;
        Ok(Self {
            organization: organization.to_string(),
            workflow_id: workflow_id.to_string(),
            step: step.to_string(),
            attempt,
        })
    }
}

impl From<EventKey> for String {
    fn from(key: EventKey) -> String {
        key.canonical()
    }
}

impl TryFrom<String> for EventKey {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::parse(&s)
    }
}

/// 幂等键的已提交回执：摘要（`apply_once` 的 saved）+ 原事件 ID 与序号（回放原结果与追溯）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EventReceipt {
    pub digest: String,
    pub event_id: String,
    pub seq: u64,
}

/// 业务事件：投递与提交的原子单元。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkflowEvent {
    /// 事件 ID（日志内唯一；内部派发的事件由 `internal_event_id` 确定性生成）
    pub event_id: String,
    /// 因果 ID：前驱事件 ID；`None` = 无前驱
    pub causal_id: Option<String>,
    /// 所属组织（空 = 未挂组织，与模板口径一致）
    pub organization: String,
    pub space_id: String,
    /// 工单（模板实例 ID）
    pub workflow_id: String,
    /// 步骤（实例的 step_id）
    pub step: String,
    /// 尝试号（幂等键的一部分；必须与实例步骤的当前尝试号一致）
    pub attempt: u32,
    /// 制品摘要：规范化原始业务输入的规范 JSON 编码
    pub digest: String,
}

impl WorkflowEvent {
    /// 从原始业务输入构造事件：摘要由接收端规范化计算（排除传输重试时间），
    /// 发送端不得自带摘要——同键重投携带相同输入得到相同摘要，回放才成立。
    pub fn new(
        organization: &str,
        space_id: &str,
        workflow_id: &str,
        step: &str,
        attempt: u32,
        payload: &str,
        event_id: &str,
        causal_id: Option<&str>,
    ) -> Result<Self, String> {
        if payload.len() > MAX_EVENT_PAYLOAD_BYTES {
            return Err(format!("事件 {event_id:?} 的业务输入超过 {} 字节", MAX_EVENT_PAYLOAD_BYTES));
        }
        let digest = digest_of(organization, space_id, workflow_id, step, attempt, payload);
        Ok(Self {
            event_id: event_id.to_string(),
            causal_id: causal_id.map(str::to_string),
            organization: organization.to_string(),
            space_id: space_id.to_string(),
            workflow_id: workflow_id.to_string(),
            step: step.to_string(),
            attempt,
            digest,
        })
    }

    /// 幂等键：组织 + 工单 + 步骤 + 尝试号。
    pub fn key(&self) -> EventKey {
        EventKey {
            organization: self.organization.clone(),
            workflow_id: self.workflow_id.clone(),
            step: self.step.clone(),
            attempt: self.attempt,
        }
    }

    /// 形状校验（投递入口与 WAL 重放共用）：标识、尝试号与摘要上限；
    /// 错误显式携带事件 ID 与违规字段。
    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.event_id, MAX_EVENT_ID_BYTES) {
            return Err(format!("非法事件 ID: {:?}", self.event_id));
        }
        if let Some(cid) = &self.causal_id {
            if !is_safe_id(cid, MAX_EVENT_ID_BYTES) {
                return Err(format!("事件 {} 的因果 ID 非法: {cid:?}", self.event_id));
            }
            if cid == &self.event_id {
                return Err(format!("事件 {} 的因果 ID 不能指向自身", self.event_id));
            }
        }
        if !self.organization.is_empty() && !is_safe_id(&self.organization, 48) {
            return Err(format!("事件 {} 的组织 ID 非法: {:?}", self.event_id, self.organization));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(format!("事件 {} 的空间 ID 非法: {:?}", self.event_id, self.space_id));
        }
        if !is_safe_id(&self.workflow_id, 64) {
            return Err(format!("事件 {} 的工单 ID 非法: {:?}", self.event_id, self.workflow_id));
        }
        if !is_safe_id(&self.step, 64) {
            return Err(format!("事件 {} 的步骤 ID 非法: {:?}", self.event_id, self.step));
        }
        if self.attempt == 0 {
            return Err(format!("事件 {} 的尝试号必须不小于 1", self.event_id));
        }
        if self.digest.is_empty() {
            return Err(format!("事件 {} 缺少制品摘要", self.event_id));
        }
        if self.digest.len() > MAX_EVENT_DIGEST_BYTES {
            return Err(format!("事件 {} 的摘要超过 {} 字节", self.event_id, MAX_EVENT_DIGEST_BYTES));
        }
        Ok(())
    }
}

/// 规范化原始业务输入并编码为摘要：字段按固定顺序的规范 JSON（字节确定、无歧义拼接），
/// 排除传输重试时间等每次投递都会变化的字段。序列化失败（纯字符串与整数字段，
/// 理论上不可达）得到空摘要，由事件校验拒绝。
pub fn digest_of(
    organization: &str,
    space_id: &str,
    workflow_id: &str,
    step: &str,
    attempt: u32,
    payload: &str,
) -> String {
    #[derive(Serialize)]
    struct Normalized<'a> {
        organization: &'a str,
        space_id: &'a str,
        workflow_id: &'a str,
        step: &'a str,
        attempt: u32,
        payload: &'a str,
    }
    serde_json::to_string(&Normalized { organization, space_id, workflow_id, step, attempt, payload })
        .unwrap_or_default()
}

/// 内部派发的事件 ID：实例 + 步骤 + 尝试号（同一实例内步骤完成天然唯一，
/// 字符集落在 `is_safe_id` 白名单内）。分隔符用 `-` 而不是 `.`：组件允许的字符集
/// 里只有 `.` 能拼出被 `is_safe_id` 禁止的 ".."（尾单点的合法实例/步骤 ID 不得因此
/// 派生出非法事件 ID，把实例的完成回调永久卡死）。
pub fn internal_event_id(workflow_id: &str, step: &str, attempt: u32) -> String {
    format!("{workflow_id}-{step}-{attempt}")
}

/// 投递判定结果（6.02 三态 + 等待前驱）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// 新键：可写入（与业务结果同事务提交）
    Fresh,
    /// 因果前驱未提交：订阅侧不投递，等前驱（前驱就绪后按序补投）
    WaitForPredecessor(String),
    /// 同键同摘要：回放原结果（原事件 ID 与序号）
    Replay { original_event_id: String, seq: u64 },
    /// 同键异文：冲突拒绝（digest-conflict）
    Conflict { saved_digest: String },
}

/// 与回执一起保留的提交归属。旧快照只有项目字符串，不能据此推断原空间。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(untagged)]
enum EventOwnership {
    LegacyProject(String),
    Origin(EventOrigin),
}

/// 只有成功解析提交时的空间树才会生成此记录。直属 Custom 没有项目，仍有明确归属。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EventOrigin {
    pub organization: String,
    pub space_id: String,
    department: String,
    project: Option<String>,
    release: Option<String>,
}

impl EventOrigin {
    fn capture(spaces: &SpaceStore, event: &WorkflowEvent) -> Option<Self> {
        let path = spaces.lineage(&event.space_id).ok()?;
        let department = path.first().filter(|s| s.kind == SpaceKind::Department)?;
        let ancestor = |kind| path.iter().find(|s| s.kind == kind).map(|s| s.id.clone());
        Some(Self {
            organization: event.organization.clone(),
            space_id: event.space_id.clone(),
            department: department.id.clone(),
            project: ancestor(SpaceKind::Project),
            release: ancestor(SpaceKind::Release),
        })
    }

    pub fn matches_tree(&self, spaces: &SpaceStore) -> bool {
        let Ok(path) = spaces.lineage(&self.space_id) else { return false };
        let ancestor = |kind| path.iter().find(|s| s.kind == kind).map(|s| s.id.as_str());
        ancestor(SpaceKind::Department) == Some(self.department.as_str())
            && ancestor(SpaceKind::Project) == self.project.as_deref()
            && ancestor(SpaceKind::Release) == self.release.as_deref()
    }
}

/// 对外事件日志（outbox）：已提交事件按提交顺序编全局序号（seq 只增不减），订阅面
/// 按游标增量拉取；同时维护幂等键 → 回执索引（`apply_once` 的查询面）。
/// 外部订阅面由此读取事件，与 WAL 物理文件隔离。
///
/// 07.3 保留水位（收口"事件日志无界入快照"泊车项）：`confirm` 推进订阅者已确认
/// 游标（只增不减），保留水位 = 全部订阅者已确认游标的最小值，seq ≤ 水位的已确认
/// 事件从 `entries` 裁剪（快照瘦身）。裁剪采取**保留回执索引**策略（二选一中的
/// 选择与理由）：`receipts`（幂等键 → 摘要回执）、`by_id`（事件 ID → 序号）与
/// `last_by_workflow`（工单因果链索引）永不裁剪——重投判重必须按原幂等键命中
/// （否则旧键被误判为新键、重复创建业务成果），因果前驱核对与新事件的因果续接
/// 也不依赖 `entries`；裁剪只瘦身占大头的完整事件记录。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkflowEventLog {
    /// 与永久回执一同保留。旧快照缺失时不能用当前版本空间的父级补写。
    #[serde(default)]
    projects: BTreeMap<String, EventOwnership>,
    /// 已提交且未裁剪的事件（提交序；序号 = 保留水位 + 下标 + 1）
    entries: Vec<WorkflowEvent>,
    /// 保留水位：seq ≤ 水位的已确认事件已从 `entries` 裁剪；0 = 未裁剪。只增不减。
    #[serde(default)]
    watermark: u64,
    /// 订阅者 → 已确认游标（`confirm` 推进；驱动保留水位）
    #[serde(default)]
    subscribers: BTreeMap<String, u64>,
    /// 旧游标没有负责人和交付证明，只能由管理员维护。
    #[serde(default)]
    managed: BTreeMap<String, EventSubscription>,
    /// 独立保存确认状态校验值，不能仅凭页尾等于游标推断已确认。旧库无受管订阅。
    #[serde(default)]
    retention_checkpoint: String,
    /// 事件 ID → 序号（唯一性与审计反查索引；含已裁剪条目）
    by_id: BTreeMap<String, u64>,
    /// 幂等键 → 已提交回执（`apply_once` 的 saved；永不裁剪——判重索引）
    receipts: BTreeMap<EventKey, EventReceipt>,
    /// 工单 → 最近事件 ID（因果链在裁剪后仍可续接的保留索引）
    #[serde(default)]
    last_by_workflow: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EventSubscription {
    pub owner: String,
    pub organization: String,
    nonce: String,
    initial_cursor: u64,
    pub generation: String,
    /// 仅最新一页有效。确认后保留，允许回包丢失时重试。
    pub page: Option<DeliveredPage>,
}

fn binding_digest(value: impl Serialize) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

impl EventSubscription {
    pub fn new(name: &str, owner: String, organization: String, initial_cursor: u64, nonce: String) -> Result<Self, String> {
        let generation = binding_digest((name, &owner, &organization, initial_cursor, &nonce))?;
        Ok(Self { owner, organization, initial_cursor, nonce, generation, page: None })
    }

    fn validate(&self, name: &str) -> Result<(), String> {
        if !is_safe_id(name, 64) || !is_safe_id(&self.organization, 48)
            || self.owner.trim().is_empty() || self.owner.len() > 64 || self.nonce.is_empty()
            || self.generation != binding_digest((name, &self.owner, &self.organization, self.initial_cursor, &self.nonce))?
        {
            return Err("非法订阅标识、负责人、组织或登记代次".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeliveredPage {
    after: u64,
    receipt: PageReceipt,
    digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PageReceipt {
    pub cursor: u64,
    pub sha256: String,
}

/// 订阅面拉取到的一条日志项（对外形态，不含 WAL 物理信息）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EventLogEntry {
    pub seq: u64,
    pub event: WorkflowEvent,
}

impl WorkflowEventLog {
    /// 投递/重投判定（只读，不落状态）：先按幂等键（组织 + 工单 + 步骤 + 尝试号）过
    /// `event_receipt::apply_once`，再对新键核对因果前驱已提交（乱序先等前驱）。
    pub fn admit(&self, event: &WorkflowEvent) -> Result<Admission, String> {
        event.validate()?;
        let key = event.key();
        match apply_once(self.receipts.get(&key).map(|r| r.digest.as_str()), &event.digest) {
            Ok(true) => {
                if let Some(cid) = event.causal_id.clone() {
                    if !self.by_id.contains_key(&cid) {
                        return Ok(Admission::WaitForPredecessor(cid));
                    }
                }
                Ok(Admission::Fresh)
            }
            Ok(false) => {
                let r = &self.receipts[&key];
                Ok(Admission::Replay { original_event_id: r.event_id.clone(), seq: r.seq })
            }
            Err("conflict") => {
                Ok(Admission::Conflict { saved_digest: self.receipts[&key].digest.clone() })
            }
            Err(other) => Err(format!("事件 {} 的摘要判定失败: {other}", event.event_id)),
        }
    }

    /// 实时的两种提交和 WAL 顺序重放共用提交当时的空间树。
    pub fn commit_in_spaces(
        &mut self,
        spaces: &SpaceStore,
        event: WorkflowEvent,
    ) -> Result<u64, String> {
        let origin = EventOrigin::capture(spaces, &event);
        let id = event.event_id.clone();
        let seq = self.commit(event)?;
        if let Some(origin) = origin {
            self.projects.insert(id, EventOwnership::Origin(origin));
        }
        Ok(seq)
    }

    pub fn origin(&self, id: &str) -> Option<&EventOrigin> {
        match self.projects.get(id)? {
            EventOwnership::Origin(origin) => Some(origin),
            EventOwnership::LegacyProject(_) => None,
        }
    }

    pub(crate) fn project(&self, id: &str) -> Option<&str> {
        match self.projects.get(id)? {
            EventOwnership::Origin(origin) => origin.project.as_deref(),
            EventOwnership::LegacyProject(project) => Some(project),
        }
    }

    /// 提交新事件（append + 回执）。只接受新键且因果前驱已提交、事件 ID 未被占用的
    /// 事件——回放与冲突由调用方在审计层处理，重放记录不进日志。全部校验先于任何
    /// 落状态动作，失败时日志与回执原样保留。返回新条目的序号。
    pub fn commit(&mut self, event: WorkflowEvent) -> Result<u64, String> {
        match self.admit(&event)? {
            Admission::Fresh => {}
            Admission::Replay { original_event_id, .. } => {
                return Err(format!(
                    "事件 {} 的幂等键已有回执（原事件 {original_event_id}），重放记录拒绝提交",
                    event.event_id
                ));
            }
            Admission::Conflict { saved_digest } => {
                return Err(format!(
                    "事件 {} 与同幂等键已提交摘要冲突（digest-conflict）: 已提交 {saved_digest} ≠ 本次 {}",
                    event.event_id, event.digest
                ));
            }
            Admission::WaitForPredecessor(cid) => {
                return Err(format!("事件 {} 的因果前驱 {cid} 未提交，拒绝提交", event.event_id));
            }
        }
        if self.by_id.contains_key(&event.event_id) {
            return Err(format!("事件 ID 已被占用，拒绝提交: {}", event.event_id));
        }
        let seq = self.watermark + self.entries.len() as u64 + 1;
        self.receipts.insert(
            event.key(),
            EventReceipt { digest: event.digest.clone(), event_id: event.event_id.clone(), seq },
        );
        self.by_id.insert(event.event_id.clone(), seq);
        self.last_by_workflow.insert(event.workflow_id.clone(), event.event_id.clone());
        self.entries.push(event);
        Ok(seq)
    }

    /// 订阅面游标增量拉取：seq 严格大于 `cursor` 的已提交事件按提交序返回（至多
    /// `limit` 条；0 取默认，超上限截断），只含 `filter` 放行的条目。返回
    /// (条目, 下一个游标)；游标 = 已确认的最大 seq，seq ≤ 游标的条目不重发——
    /// 被过滤掉的条目不推游标，可见域扩大后仍可拉到。
    pub fn pull_after<F: Fn(&WorkflowEvent) -> bool>(
        &self,
        cursor: u64,
        limit: usize,
        filter: F,
    ) -> (Vec<EventLogEntry>, u64) {
        let limit = if limit == 0 { DEFAULT_EVENT_PULL_LIMIT } else { limit.min(MAX_EVENT_PULL_LIMIT) };
        let mut out = Vec::new();
        let mut next = cursor;
        for (idx, event) in self.entries.iter().enumerate() {
            let seq = self.watermark + idx as u64 + 1;
            if seq <= cursor {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            if filter(event) {
                out.push(EventLogEntry { seq, event: event.clone() });
                next = seq;
            }
        }
        (out, next)
    }

    /// 按序号取未裁剪的已提交事件（审计目标 `event:<ID>` 反查空间用；
    /// seq ≤ 保留水位的事件已裁剪，返回 `None`）。
    pub fn get(&self, seq: u64) -> Option<&WorkflowEvent> {
        let idx = seq.checked_sub(self.watermark.checked_add(1)?)? as usize;
        self.entries.get(idx)
    }

    /// 事件 ID → 序号（含已裁剪条目：索引保留）。
    pub fn seq_of(&self, event_id: &str) -> Option<u64> {
        self.by_id.get(event_id).copied()
    }

    /// 指定工单（实例）最近一条已提交事件的事件 ID（内部事件的因果前驱查找用；
    /// 保留索引，裁剪后续接仍成立）。
    pub fn last_event_id_of(&self, workflow_id: &str) -> Option<String> {
        self.last_by_workflow.get(workflow_id).cloned()
    }

    pub fn subscription(&self, name: &str) -> Option<(&EventSubscription, u64)> {
        Some((self.managed.get(name)?, self.subscriber_cursor(name)?))
    }

    pub(crate) fn has_managed(&self) -> bool {
        !self.managed.is_empty()
    }

    /// 对全部确认点（含管理游标）、登记代次和在途页建立一致性检查点。
    /// WAL 只记录前态摘要，不复制订阅表。无受管订阅时保留历史空值。
    fn checkpoint(&self) -> Result<String, String> {
        if !self.has_managed() {
            return Ok(String::new());
        }
        binding_digest((self.watermark, &self.subscribers, &self.managed))
    }

    pub fn retention_checkpoint(&self) -> &str {
        &self.retention_checkpoint
    }

    pub(crate) fn validate_subscriptions(&self) -> Result<(), String> {
        if self.retention_checkpoint != self.checkpoint()? {
            return Err("快照订阅确认状态不匹配".into());
        }
        for (name, sub) in &self.managed {
            sub.validate(name)?;
            let cursor = self.subscriber_cursor(name).ok_or("订阅游标缺失")?;
            if sub.initial_cursor > self.watermark || cursor < self.watermark || cursor > self.committed() {
                return Err("订阅游标越界".into());
            }
            match &sub.page {
                Some(page) if self.ack_start(name, &page.receipt).is_some() => (),
                None if cursor == sub.initial_cursor => (),
                _ => return Err("订阅页与快照不匹配".into()),
            }
        }
        Ok(())
    }

    pub(crate) fn register(&mut self, name: &str, sub: &EventSubscription) -> Result<(), String> {
        sub.validate(name)?;
        if self.subscribers.contains_key(name) || sub.initial_cursor != self.watermark || sub.page.is_some() {
            return Err("订阅已存在或初始状态错误".into());
        }
        self.subscribers.insert(name.into(), self.watermark);
        self.managed.insert(name.into(), sub.clone());
        self.retention_checkpoint = self.checkpoint()?;
        Ok(())
    }

    /// 历史游标没有登记代次，使用与摘要不相交的显式标识，仅允许管理员注销。
    pub fn generation(&self, name: &str) -> &str {
        self.managed.get(name).map_or("legacy", |s| s.generation.as_str())
    }

    /// 注销只解除阻塞，不隐式裁剪。下一次确认才重算水位。
    pub(crate) fn unregister(&mut self, name: &str, generation: &str) -> Result<(), String> {
        if self.generation(name) != generation {
            return Err("注销代次不匹配".into());
        }
        self.subscribers.remove(name).ok_or("订阅不存在")?;
        self.managed.remove(name);
        self.retention_checkpoint = self.checkpoint()?;
        Ok(())
    }

    /// 对服务端保留的有序原文取摘要，不使用响应中按权限隐去的前驱字段。
    pub fn bind_page(&self, name: &str, receipt: PageReceipt) -> Result<DeliveredPage, String> {
        let (sub, after) = self.subscription(name).ok_or("未登记订阅")?;
        if after < self.watermark || receipt.cursor <= after || receipt.cursor > self.committed()
            || receipt.cursor - after > MAX_EVENT_PULL_LIMIT as u64
            || receipt.sha256.len() != 64 || !receipt.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("非法订阅交付范围或回执".into());
        }
        let events = &self.entries[(after - self.watermark) as usize..(receipt.cursor - self.watermark) as usize];
        if events.iter().any(|e| e.organization != sub.organization) {
            return Err("订阅页跨组织".into());
        }
        let digest = binding_digest((&sub.generation, after, &receipt, events))?;
        Ok(DeliveredPage { after, receipt, digest })
    }

    pub(crate) fn deliver_page(&mut self, name: &str, page: &DeliveredPage) -> Result<(), String> {
        if self.bind_page(name, page.receipt.clone())? != *page {
            return Err("订阅页原文或归属不匹配".into());
        }
        self.managed.get_mut(name).unwrap().page = Some(page.clone());
        self.retention_checkpoint = self.checkpoint()?;
        Ok(())
    }

    fn ack_start(&self, name: &str, page: &PageReceipt) -> Option<u64> {
        let (sub, start) = self.subscription(name)?;
        let delivered = sub.page.as_ref()?;
        if start < self.watermark || page.cursor < start || &delivered.receipt != page {
            return None;
        }
        if page.cursor > start && self.bind_page(name, page.clone()).ok()? != *delivered {
            return None;
        }
        Some(start)
    }

    /// 新页一定要核验。注销慢订阅后还可能连带裁剪旧前缀，只额外核验本次
    /// 真正回收的部分；未回收的旧页不要求仍有权限。原样重试不触发回收。
    pub fn ack_sequences(&self, name: &str, page: &PageReceipt) -> Option<impl Iterator<Item = u64>> {
        let start = self.ack_start(name, page)?;
        let prune = if page.cursor == start {
            self.watermark
        } else {
            self.subscribers.iter().map(|(id, &n)| if id == name { page.cursor } else { n }).min()?
        };
        Some((self.watermark..prune.min(start)).chain(start..page.cursor).map(|i| i + 1))
    }

    pub(crate) fn ack_page(&mut self, name: &str, generation: &str, page: &PageReceipt) -> Result<(), String> {
        if self.generation(name) != generation {
            return Err("确认代次不匹配".into());
        }
        let after = self.ack_start(name, page).ok_or("订阅回执不匹配")?;
        if page.cursor != after {
            self.advance(name, page.cursor)?;
        }
        Ok(())
    }

    /// 旧 WAL 与管理员维护专用，不能覆盖受管订阅的确认。
    pub fn confirm(&mut self, subscriber: &str, cursor: u64) -> Result<u64, String> {
        if self.managed.contains_key(subscriber) {
            return Err("受管订阅必须凭交付回执确认".into());
        }
        self.advance(subscriber, cursor)
    }

    /// 07.3 订阅者游标确认与保留水位：推进该订阅者的已确认游标（只增不减），
    /// 保留水位推进到全部订阅者已确认游标的最小值，并把 seq ≤ 水位的已确认事件
    /// 从 `entries` 裁剪（快照瘦身）。回执索引、事件 ID 索引与工单因果链索引保留
    /// （见结构体文档）。返回推进后的保留水位。
    fn advance(&mut self, subscriber: &str, cursor: u64) -> Result<u64, String> {
        if !is_safe_id(subscriber, 64) {
            return Err(format!("非法订阅者标识: {subscriber:?}"));
        }
        let last = self.watermark + self.entries.len() as u64;
        if cursor > last {
            return Err(format!(
                "订阅者 {subscriber} 的游标 {cursor} 超过最新序号 {last}，拒绝确认"
            ));
        }
        if let Some(&old) = self.subscribers.get(subscriber) {
            if cursor < old {
                return Err(format!(
                    "订阅者 {subscriber} 的游标只增不减（已确认 {old}，本次 {cursor}），拒绝回退"
                ));
            }
        }
        self.subscribers.insert(subscriber.to_string(), cursor);
        let min = *self.subscribers.values().min().expect("subscribers 非空");
        if min > self.watermark {
            // min ≤ 最新序号 = 水位 + 未裁剪条数，drain 上界不会越界
            self.entries.drain(0..(min - self.watermark) as usize);
            self.watermark = min;
        }
        self.retention_checkpoint = self.checkpoint()?;
        Ok(self.watermark)
    }

    /// 16.3 对照组完整性核查包含已裁剪的提交。
    pub(crate) fn receipts(&self) -> impl Iterator<Item = (&EventKey, &EventReceipt)> {
        self.receipts.iter()
    }

    /// 07.3 按原幂等键查询已提交回执（重投判重与补偿对账的查询面）。
    pub fn receipt_of(&self, key: &EventKey) -> Option<&EventReceipt> {
        self.receipts.get(key)
    }

    /// 保留水位（seq ≤ 水位的已确认事件已裁剪；0 = 未裁剪）。
    pub fn watermark(&self) -> u64 {
        self.watermark
    }

    /// 订阅者已确认游标。
    pub fn subscriber_cursor(&self, subscriber: &str) -> Option<u64> {
        self.subscribers.get(subscriber).copied()
    }

    /// 已提交事件总数（含已裁剪：水位 + 未裁剪条数）。
    pub fn committed(&self) -> u64 {
        self.watermark + self.entries.len() as u64
    }

    /// 从未裁剪条目重建工单因果链索引：07.2 时代的旧快照没有该索引（serde 缺省为空），
    /// 启动加载后补齐；已裁剪工单的最近事件不在 `entries` 里，维持索引原值。
    /// 幂等：重复调用结果不变。
    pub fn rebuild_last_by_workflow(&mut self) {
        for event in &self.entries {
            self.last_by_workflow.insert(event.workflow_id.clone(), event.event_id.clone());
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// 订阅侧乱序缓冲：因果前驱未提交的事件持留（不投递），前驱就绪后按序补投。
/// 持留是传输层状态（不落盘）：重启后未补投的事件由上游按至少一次语义重投，
/// 幂等由回执索引（`apply_once`）兜底。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct EventHoldQueue {
    /// 按到达序持留的事件
    held: Vec<WorkflowEvent>,
}

impl EventHoldQueue {
    pub fn hold(&mut self, event: WorkflowEvent) {
        self.held.push(event);
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// 是否已持留同事件 ID 或同幂等键的事件：同一事件的重复乱序投递不重复持留
    /// （前驱就绪后只会补投一份，其余按回放处理）。
    pub fn holds(&self, event: &WorkflowEvent) -> bool {
        let key = event.key();
        self.held.iter().any(|e| e.event_id == event.event_id || e.key() == key)
    }

    /// 释放所有前驱已提交的持留事件，按到达序返回。级联释放：本次刚释放（尚未落
    /// 日志）的事件视同已就绪，其后续持留事件的前驱链随释放逐个接通。
    pub fn release_ready(&mut self, log: &WorkflowEventLog) -> Vec<WorkflowEvent> {
        let mut released = Vec::new();
        let mut ready_ids: Vec<String> = Vec::new();
        let mut i = 0;
        while i < self.held.len() {
            let ok = self.held[i]
                .causal_id
                .as_ref()
                .map_or(true, |cid| log.seq_of(cid).is_some() || ready_ids.iter().any(|r| r == cid));
            if ok {
                let event = self.held.remove(i);
                ready_ids.push(event.event_id.clone());
                released.push(event);
            } else {
                i += 1;
            }
        }
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, causal: Option<&str>, workflow: &str, step: &str, attempt: u32, payload: &str) -> WorkflowEvent {
        WorkflowEvent::new("alpha", "proj-a", workflow, step, attempt, payload, id, causal).unwrap()
    }

    #[test]
    fn digests_are_deterministic_and_exclude_transport_time() {
        // 同一原始业务输入：两次构造摘要一致（排除传输重试时间——构造不带任何时间）
        let a = event("evt-1", None, "wf-1", "a", 1, "artifact-v1");
        let b = event("evt-1", None, "wf-1", "a", 1, "artifact-v1");
        assert_eq!(a.digest, b.digest);
        assert!(!a.digest.is_empty());
        // 输入不同（负载/步骤/尝试号）摘要不同：同号异文可判
        assert_ne!(a.digest, event("evt-1", None, "wf-1", "a", 1, "artifact-v2").digest);
        assert_ne!(a.digest, event("evt-1", None, "wf-1", "b", 1, "artifact-v1").digest);
        assert_ne!(a.digest, event("evt-1", None, "wf-1", "a", 2, "artifact-v1").digest);
        // 字段拼接无歧义：("ab","c") 与 ("a","bc") 的规范化编码不同
        assert_ne!(
            digest_of("alpha", "proj-a", "ab", "c", 1, "p"),
            digest_of("alpha", "proj-a", "a", "bc", 1, "p")
        );
        // 超长业务输入在构造期拒绝
        assert!(WorkflowEvent::new("alpha", "proj-a", "wf-1", "a", 1, &"x".repeat(MAX_EVENT_PAYLOAD_BYTES + 1), "evt-1", None).is_err());
    }

    #[test]
    fn event_validation_rejects_bad_shapes_with_identifiers() {
        assert!(event("evt-ok", None, "wf-1", "a", 1, "p").validate().is_ok());
        assert!(event("evt-ok", Some("evt-prev"), "wf-1", "a", 1, "p").validate().is_ok());
        // 非法 ID / 因果自指 / 尝试号 0 / 空 / 超长摘要
        assert!(WorkflowEvent::new("alpha", "proj-a", "wf-1", "a", 1, "p", "Bad-ID", None).unwrap().validate().is_err());
        assert!(event("evt-ok", Some("evt-ok"), "wf-1", "a", 1, "p").validate().is_err());
        assert!(event("evt-ok", None, "wf-1", "a", 0, "p").validate().is_err());
        let mut empty = event("evt-ok", None, "wf-1", "a", 1, "p");
        empty.digest.clear();
        assert!(empty.validate().unwrap_err().contains("evt-ok"));
        let mut huge = event("evt-ok", None, "wf-1", "a", 1, "p");
        huge.digest = "d".repeat(MAX_EVENT_DIGEST_BYTES + 1);
        assert!(huge.validate().is_err());
    }

    #[test]
    fn admit_and_commit_implement_apply_once_and_causal_rules() {
        let mut log = WorkflowEventLog::default();
        let e1 = event("evt-1", None, "wf-1", "a", 1, "v1");
        assert_eq!(log.admit(&e1).unwrap(), Admission::Fresh);
        assert_eq!(log.commit(e1.clone()).unwrap(), 1);

        // 同键同摘要（重投）：回放原结果，不新增条目
        let dup = event("evt-1-redeliver", None, "wf-1", "a", 1, "v1");
        assert_eq!(
            log.admit(&dup).unwrap(),
            Admission::Replay { original_event_id: "evt-1".into(), seq: 1 }
        );
        // 同键异文：冲突
        let foreign = event("evt-2", None, "wf-1", "a", 1, "v2");
        assert_eq!(log.admit(&foreign).unwrap(), Admission::Conflict { saved_digest: e1.digest.clone() });

        // 因果前驱已提交：新键可写入；前驱未提交：等待前驱
        let child = event("evt-3", Some("evt-1"), "wf-1", "b", 1, "v1");
        assert_eq!(log.admit(&child).unwrap(), Admission::Fresh);
        let orphan = event("evt-4", Some("ghost"), "wf-1", "b", 1, "v1");
        assert_eq!(log.admit(&orphan).unwrap(), Admission::WaitForPredecessor("ghost".into()));

        // 提交只收新键：重放/冲突/悬空因果的提交被拒，事件 ID 不得复用
        assert_eq!(log.commit(dup).unwrap_err().contains("重放记录拒绝提交"), true);
        assert!(log.commit(foreign).unwrap_err().contains("digest-conflict"));
        assert!(log.commit(orphan).unwrap_err().contains("因果前驱"));
        assert_eq!(log.commit(child.clone()).unwrap(), 2);
        let id_clash = event("evt-3", None, "wf-2", "x", 1, "v1");
        assert!(log.commit(id_clash).unwrap_err().contains("事件 ID 已被占用"));
        assert_eq!(log.len(), 2);

        // 回执索引：键查摘要、事件查序号
        assert_eq!(log.seq_of("evt-3"), Some(2));
        assert_eq!(log.get(1).unwrap().event_id, "evt-1");
        assert_eq!(log.last_event_id_of("wf-1").as_deref(), Some("evt-3"));
    }

    #[test]
    fn hold_queue_releases_in_causal_order_after_the_predecessor() {
        let mut log = WorkflowEventLog::default();
        let mut queue = EventHoldQueue::default();
        // 子事件先于前驱到达：持留，不投递
        queue.hold(event("evt-child", Some("evt-parent"), "wf-1", "b", 1, "v1"));
        queue.hold(event("evt-grand", Some("evt-child"), "wf-1", "c", 1, "v1"));
        assert!(queue.release_ready(&log).is_empty(), "前驱未就绪不得投递");

        // 前驱就绪：按序补投（含级联）
        log.commit(event("evt-parent", None, "wf-1", "a", 1, "v1")).unwrap();
        let released = queue.release_ready(&log);
        let ids: Vec<&str> = released.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(ids, vec!["evt-child", "evt-grand"], "前驱就绪后按因果序补投");
        assert!(queue.is_empty());
    }

    #[test]
    fn hold_queue_does_not_buffer_duplicate_out_of_order_deliveries() {
        let mut queue = EventHoldQueue::default();
        let first = event("evt-child", Some("evt-parent"), "wf-1", "b", 1, "v1");
        queue.hold(first.clone());
        // 同一事件重投（同 ID）与同键换 ID 重投都不重复持留
        assert!(queue.holds(&first));
        assert!(queue.holds(&event("evt-child-again", Some("evt-parent"), "wf-1", "b", 1, "v1")));
        assert!(!queue.holds(&event("evt-other", Some("evt-parent"), "wf-1", "c", 1, "v1")));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn internal_event_ids_stay_valid_for_trailing_dot_ids() {
        // 回归（终审 Important）：实例/步骤 ID 以单个点结尾是合法 id（is_safe_id 只禁
        // ".."），派生的事件 ID 不得因此拼出被禁序列——否则该实例的完成回调永远被
        // 事件校验拒绝，实例无法推进
        let id = internal_event_id("inst1.", "a.", 1);
        assert!(is_safe_id(&id, MAX_EVENT_ID_BYTES), "派生的事件 ID 必须过自身校验: {id}");
        let event = WorkflowEvent::new("alpha", "proj-a", "inst1.", "a.", 1, "p", &id, None).unwrap();
        event.validate().unwrap();
        assert_eq!(event.event_id, "inst1.-a.-1");
    }

    #[test]
    fn pull_after_is_incremental_by_cursor_and_respects_scope_filter() {
        let mut log = WorkflowEventLog::default();
        log.commit(event("evt-1", None, "wf-1", "a", 1, "v1")).unwrap();
        log.commit(event("evt-2", Some("evt-1"), "wf-1", "b", 1, "v1")).unwrap();
        log.commit(event("evt-3", None, "wf-9", "z", 1, "v9")).unwrap(); // 另一空间的条目

        let (page, next) = log.pull_after(0, 2, |_| true);
        assert_eq!(page.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(next, 2);
        // 游标前移后不重发已确认事件
        let (page, next) = log.pull_after(2, 2, |_| true);
        assert_eq!(page.iter().map(|e| e.event.event_id.as_str()).collect::<Vec<_>>(), vec!["evt-3"]);
        assert_eq!(next, 3);
        let (page, next) = log.pull_after(3, 8, |_| true);
        assert!(page.is_empty());
        assert_eq!(next, 3, "没有新条目时游标不动");

        // 可见域过滤：不放行的条目被跳过，游标停在最后一条放行条目上
        let (page, next) = log.pull_after(0, 8, |e| e.workflow_id == "wf-1");
        assert_eq!(page.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(next, 2);
        // limit 为 0 取默认值，超上限截断
        assert_eq!(log.pull_after(0, 0, |_| true).0.len(), 3);
        assert_eq!(log.pull_after(0, MAX_EVENT_PULL_LIMIT + 10, |_| true).0.len(), 3);
    }

    /// 07.3 保留水位：水位 = 全部订阅者已确认游标的最小值；水位前的已确认事件
    /// 裁剪（快照瘦身），判重（回执索引）、因果（事件 ID 索引 + 工单因果链索引）
    /// 与审计反查不受裁剪影响；游标只增不减、不得超过最新序号。
    #[test]
    fn confirm_advances_the_watermark_to_the_minimum_and_prunes_safely() {
        let mut log = WorkflowEventLog::default();
        log.commit(event("evt-1", None, "wf-1", "a", 1, "v1")).unwrap();
        log.commit(event("evt-2", Some("evt-1"), "wf-1", "b", 1, "v1")).unwrap();
        log.commit(event("evt-3", None, "wf-9", "z", 1, "v9")).unwrap();
        assert_eq!(log.committed(), 3);

        // 慢订阅者先确认 1：水位推进到 1，seq 1 裁剪
        assert_eq!(log.confirm("sub-slow", 1).unwrap(), 1);
        assert_eq!(log.watermark(), 1);
        assert_eq!(log.len(), 2, "已确认事件裁剪后不再占快照");
        assert_eq!(log.committed(), 3, "已提交总数含已裁剪条目");
        assert_eq!(log.get(1), None, "已裁剪的 seq 取不到");
        assert_eq!(log.get(2).unwrap().event_id, "evt-2");

        // 快订阅者确认 3：水位被慢订阅者钉在 1（最小值），不裁剪
        assert_eq!(log.confirm("sub-fast", 3).unwrap(), 1, "水位 = 全部订阅者的最小游标");
        assert_eq!(log.len(), 2);

        // 已裁剪事件的重投按原幂等键命中：判重不受裁剪影响
        let redeliver = event("evt-1-again", None, "wf-1", "a", 1, "v1");
        assert_eq!(
            log.admit(&redeliver).unwrap(),
            Admission::Replay { original_event_id: "evt-1".into(), seq: 1 }
        );

        // 慢订阅者补齐到 3：水位推进到 3，全部裁剪
        assert_eq!(log.confirm("sub-slow", 3).unwrap(), 3);
        assert!(log.is_empty());
        assert_eq!(log.committed(), 3);

        // 裁剪后：拉取只返回水位之后的条目（已裁剪的不重发）；新事件续接新序号
        log.commit(event("evt-4", Some("evt-3"), "wf-9", "z", 2, "v9")).unwrap();
        let (page, next) = log.pull_after(0, 8, |_| true);
        assert_eq!(page.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4], "已裁剪条目不重发");
        assert_eq!(next, 4);
        assert_eq!(log.seq_of("evt-1"), Some(1), "事件 ID 索引保留（审计反查）");
        assert_eq!(
            log.last_event_id_of("wf-1").as_deref(),
            Some("evt-2"),
            "工单因果链索引保留（裁剪后续接仍成立）"
        );

        // 游标只增不减、不得超过最新序号、订阅者标识须合法
        assert!(log.confirm("sub-fast", 2).unwrap_err().contains("只增不减"));
        assert!(log.confirm("sub-fast", 99).unwrap_err().contains("超过最新序号"));
        assert!(log.confirm("Bad/Sub", 1).unwrap_err().contains("非法订阅者标识"));
        assert_eq!(log.subscriber_cursor("sub-slow"), Some(3));
    }

    /// 07.3 裁剪不破坏因果：因果前驱已裁剪（但已提交）的新事件不是"等待前驱"；
    /// 旧快照（07.2 时代，无因果链索引）加载后 `rebuild_last_by_workflow` 补齐。
    #[test]
    fn pruning_preserves_causal_checks_and_the_chain_index() {
        let mut log = WorkflowEventLog::default();
        log.commit(event("evt-1", None, "wf-1", "a", 1, "v1")).unwrap();
        log.commit(event("evt-2", None, "wf-2", "x", 1, "v1")).unwrap();
        log.confirm("only-sub", 2).unwrap();
        assert!(log.is_empty());

        // 前驱 evt-1 已提交但已裁剪：新事件按已提交处理（Fresh），不等待前驱
        let child = event("evt-3", Some("evt-1"), "wf-1", "b", 1, "v1");
        assert_eq!(log.admit(&child).unwrap(), Admission::Fresh);
        assert_eq!(log.commit(child).unwrap(), 3, "序号在裁剪后继续单调递增");

        // 旧快照升级：因果链索引缺省为空，重建后按未裁剪条目补齐
        let mut legacy: WorkflowEventLog =
            serde_json::from_str(&serde_json::to_string(&WorkflowEventLog::default()).unwrap())
                .unwrap();
        legacy.commit(event("evt-old", None, "wf-1", "a", 1, "v1")).unwrap();
        let mut upgraded: WorkflowEventLog = serde_json::from_value(serde_json::json!({
            "entries": legacy.entries,
            "by_id": legacy.by_id,
            "receipts": {}
        }))
        .unwrap();
        assert_eq!(upgraded.last_event_id_of("wf-1"), None, "旧快照没有因果链索引");
        upgraded.rebuild_last_by_workflow();
        assert_eq!(upgraded.last_event_id_of("wf-1").as_deref(), Some("evt-old"));
    }
}
