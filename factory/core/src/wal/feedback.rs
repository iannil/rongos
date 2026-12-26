//! 16.3 业务快照只引用已提交的原始记录。服务端在进入这里之前检查当前权限。
use super::FactoryStateSnapshot;
use crate::space::SpaceStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

mod experiment;
mod reuse;
pub use experiment::{Proposal, ProposalKey, Propose, Review, Sample};
pub use reuse::{Credit, Reuse};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub uses: BTreeMap<String, Credit>,
    pub proposals: BTreeMap<String, Proposal>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Feedback {
    Reuse(Reuse),
    Propose(Propose),
    Review(Review),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed<T> {
    pub input: T,
    pub actor: String,
    pub at_ms: u64,
}

impl<T: PartialEq> Signed<T> {
    fn retry(&self, input: &T, actor: &str) -> Result<bool, String> {
        if self.actor == actor && self.input == *input {
            Ok(false)
        } else {
            Err("同一编号已登记不同内容或操作者".into())
        }
    }
}

impl FactoryStateSnapshot {
    /// 预检与 WAL 重放共用。相同操作者原样重试保留首次回执。
    pub fn apply_feedback(&mut self, input: &Feedback, actor: &str, at_ms: u64) -> Result<bool, String> {
        if actor.trim().is_empty() || at_ms == 0 {
            return Err("缺少操作者或时刻".into());
        }
        match input {
            Feedback::Reuse(r) => self.credit(r, actor, at_ms),
            Feedback::Propose(p) => self.propose(p, actor, at_ms),
            Feedback::Review(r) => self.review(r, actor, at_ms),
        }
    }
}
