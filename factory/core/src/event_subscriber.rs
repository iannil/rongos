//! 07.3 订阅端（远端）补偿模型：进程内建模（边界：不做真实远端网络协议，
//! 外部协议以专项规格为准）。
//!
//! - 拉取到的每条事件按**原幂等键**（组织 + 工单 + 步骤 + 尝试号）过
//!   `event_receipt::apply_once`：新键执行业务动作并落业务成果与回执；同键同摘要
//!   回放原结果（不重复执行业务动作、不重复创建业务成果）。
//! - 回执可丢失（`lose_receipts` 演练注入）：远端已处理（效果已发生）但回执丢失后，
//!   重投按原幂等键查询命中已处理 → `replayed` → 补偿动作只做**补记回执/对账**
//!   （用原结果回填回执台账），不做第二次业务执行。
//! - 同键异文拒绝（digest-conflict）：远端不执行冲突内容。

use crate::event_receipt::apply_once;
use crate::workflow_event::{EventKey, EventLogEntry, EventReceipt};
use std::collections::BTreeMap;

/// 订阅端处理一条事件的结果。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscribeOutcome {
    /// 新幂等键：业务动作已执行，业务成果与回执落账
    Applied { seq: u64 },
    /// 同键同摘要（重投）：回放原结果（原事件 ID 与序号），不重复执行
    Replayed { original_event_id: String, seq: u64 },
}

/// 订阅端模型：业务成果（幂等键 → 原结果回执）不可丢；回执台账可丢失、可补记。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventSubscriber {
    /// 幂等键 → 已执行的业务成果（原结果：摘要 + 原事件 ID 与序号）——业务效果
    outcomes: BTreeMap<EventKey, EventReceipt>,
    /// 幂等键 → 已确认回执（对账台账；可丢失、可补记）
    receipts: BTreeMap<EventKey, EventReceipt>,
    /// 业务执行次数（演练断言：重投不重复执行）
    executions: usize,
    /// 回放次数（重投按原幂等键命中原结果）
    replays: usize,
}

impl EventSubscriber {
    pub fn new() -> Self {
        Self::default()
    }

    /// 处理一条拉取到的事件：按原幂等键过 `apply_once`。
    /// - 新键：执行业务动作（`executions` 递增），成果与回执落账；
    /// - 同键同摘要：回放原结果，不重复执行；补偿只补记回执（对账）；
    /// - 同键异文：拒绝（错误带事件 ID 与幂等键）。
    pub fn apply(&mut self, entry: &EventLogEntry) -> Result<SubscribeOutcome, String> {
        let event = &entry.event;
        let key = event.key();
        match apply_once(self.outcomes.get(&key).map(|r| r.digest.as_str()), &event.digest) {
            Ok(true) => {
                let receipt =
                    EventReceipt { digest: event.digest.clone(), event_id: event.event_id.clone(), seq: entry.seq };
                self.outcomes.insert(key.clone(), receipt.clone());
                self.receipts.insert(key, receipt);
                self.executions += 1;
                Ok(SubscribeOutcome::Applied { seq: entry.seq })
            }
            Ok(false) => {
                // 回放原结果：不重复执行业务动作；补偿只补记回执（用原结果回填台账）
                let original = self.outcomes[&key].clone();
                self.receipts.insert(key, original.clone());
                self.replays += 1;
                Ok(SubscribeOutcome::Replayed { original_event_id: original.event_id, seq: original.seq })
            }
            Err("conflict") => Err(format!(
                "订阅端 digest-conflict: 事件 {} 与幂等键 {:?} 的已执行摘要冲突（同号异文，拒绝执行）",
                event.event_id, key
            )),
            Err(other) => Err(format!("事件 {} 的摘要判定失败: {other}", event.event_id)),
        }
    }

    /// 演练注入：丢失全部回执（业务成果保留）——模拟"远端成功后回执丢失"。
    pub fn lose_receipts(&mut self) {
        self.receipts.clear();
    }

    /// 业务执行次数（新键处理才递增；回放不递增）。
    pub fn executions(&self) -> usize {
        self.executions
    }

    /// 回放次数（重投按原幂等键命中）。
    pub fn replays(&self) -> usize {
        self.replays
    }

    /// 按原幂等键查回执（对账台账）。
    pub fn receipt_of(&self, key: &EventKey) -> Option<&EventReceipt> {
        self.receipts.get(key)
    }

    /// 按原幂等键查已执行的业务成果（原结果回执）。
    pub fn outcome_of(&self, key: &EventKey) -> Option<&EventReceipt> {
        self.outcomes.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow_event::WorkflowEvent;

    fn entry(id: &str, workflow: &str, step: &str, attempt: u32, payload: &str, seq: u64) -> EventLogEntry {
        let event = WorkflowEvent::new("alpha", "proj-a", workflow, step, attempt, payload, id, None)
            .unwrap();
        EventLogEntry { seq, event }
    }

    /// 新键执行一次；重投（同键同摘要，换事件 ID）回放原结果、不重复执行、
    /// 回执丢失后补记（对账）；同键异文拒绝。
    #[test]
    fn redelivery_queries_the_original_key_replays_and_only_re_receipts() {
        let mut sub = EventSubscriber::new();
        let first = entry("evt-a-1", "wf-1", "a", 1, "artifact-a-v1", 1);
        assert_eq!(sub.apply(&first).unwrap(), SubscribeOutcome::Applied { seq: 1 });
        assert_eq!(sub.executions(), 1);
        assert_eq!(sub.receipt_of(&first.event.key()).unwrap().event_id, "evt-a-1");

        // 重投（远端成功后回执丢失）：按原幂等键查询 → 命中已处理 → 回放原结果
        sub.lose_receipts();
        assert!(sub.receipt_of(&first.event.key()).is_none(), "回执已丢失");
        assert!(sub.outcome_of(&first.event.key()).is_some(), "业务成果（效果）仍在");
        let redeliver = entry("evt-a-1b-late", "wf-1", "a", 1, "artifact-a-v1", 1);
        assert_eq!(
            sub.apply(&redeliver).unwrap(),
            SubscribeOutcome::Replayed { original_event_id: "evt-a-1".into(), seq: 1 },
            "回放的是原结果（原事件 ID 与序号）"
        );
        assert_eq!(sub.executions(), 1, "补偿不做第二次业务执行");
        assert_eq!(sub.replays(), 1);
        // 补偿动作 = 补记回执（对账台账回填原结果）
        let receipt = sub.receipt_of(&first.event.key()).unwrap();
        assert_eq!((receipt.event_id.as_str(), receipt.seq), ("evt-a-1", 1));

        // 同键异文：拒绝且不执行
        let conflict = entry("evt-a-evil", "wf-1", "a", 1, "artifact-a-TAMPERED", 1);
        let err = sub.apply(&conflict).unwrap_err();
        assert!(err.contains("evt-a-evil") && err.contains("digest-conflict"), "{err}");
        assert_eq!(sub.executions(), 1);

        // 新键（步骤 b）：正常执行
        let next = entry("evt-b-1", "wf-1", "b", 1, "artifact-b-v1", 2);
        assert_eq!(sub.apply(&next).unwrap(), SubscribeOutcome::Applied { seq: 2 });
        assert_eq!(sub.executions(), 2);
    }
}
