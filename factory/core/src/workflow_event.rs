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
//! - 订阅侧乱序先等前驱：因果前驱未提交的事件持留（不投递），前驱就绪后按序补投；
//!   持留是传输层状态（不落盘），重启后由上游按至少一次语义重投，幂等由回执兜底。

use crate::event_receipt::apply_once;
use crate::ids::is_safe_id;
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

/// 对外事件日志（outbox）：已提交事件按提交顺序编全局序号（seq = 下标 + 1，只增不减），
/// 订阅面按游标增量拉取；同时维护幂等键 → 回执索引（`apply_once` 的查询面）。
/// 外部订阅面由此读取事件，与 WAL 物理文件隔离。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkflowEventLog {
    /// 已提交事件（提交序；序号 = 下标 + 1）
    entries: Vec<WorkflowEvent>,
    /// 事件 ID → 序号（唯一性与审计反查索引）
    by_id: BTreeMap<String, u64>,
    /// 幂等键 → 已提交回执（`apply_once` 的 saved）
    receipts: BTreeMap<EventKey, EventReceipt>,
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
        let seq = self.entries.len() as u64 + 1;
        self.receipts.insert(
            event.key(),
            EventReceipt { digest: event.digest.clone(), event_id: event.event_id.clone(), seq },
        );
        self.by_id.insert(event.event_id.clone(), seq);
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
            let seq = idx as u64 + 1;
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

    /// 按序号取已提交事件（审计目标 `event:<ID>` 反查空间用）。
    pub fn get(&self, seq: u64) -> Option<&WorkflowEvent> {
        self.entries.get(seq.checked_sub(1)? as usize)
    }

    /// 事件 ID → 序号。
    pub fn seq_of(&self, event_id: &str) -> Option<u64> {
        self.by_id.get(event_id).copied()
    }

    /// 指定工单（实例）最近一条已提交事件（内部事件的因果前驱查找用）。
    pub fn last_of(&self, workflow_id: &str) -> Option<&WorkflowEvent> {
        self.entries.iter().rev().find(|e| e.workflow_id == workflow_id)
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
        assert_eq!(log.last_of("wf-1").unwrap().event_id, "evt-3");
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
}
