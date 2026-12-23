//! 岗位会签台账（05.3）：门禁独立签署成功后登记的持久条目。
//! 每条记录注明主体、岗位、时间与对象（五态工单的门禁审批），经 WAL 先落盘再改内存，
//! 可按可见域查询（`CountersignList`）。台账按登记先后保存，超过上限保留最近
//! `MAX_COUNTERSIGNS` 条；WAL 重放与快照两条路径共用 `append` 的校验上限。

use crate::ids::is_safe_id;
use serde::{Deserialize, Serialize};

/// 台账内存与 WAL 重放的条目上限（保留最近）
pub const MAX_COUNTERSIGNS: usize = 4096;

/// 一条岗位会签记录：谁（主体）、以什么岗位、何时、对哪个对象签署。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CountersignRecord {
    pub principal: String,
    /// 会签岗位（05.1 六键成员关系里的 post，如 "qa"）
    pub post: String,
    /// 会签所属空间（供可见域过滤）
    pub space_id: String,
    /// 会签对象：门禁审批对应的五态工单 ID
    pub object: String,
    pub ts_ms: u64,
}

impl CountersignRecord {
    pub fn validate(&self) -> Result<(), String> {
        if self.principal.trim().is_empty() || self.principal.len() > 64 {
            return Err(format!("会签主体名非法: {:?}", self.principal));
        }
        if !is_safe_id(&self.post, 48) {
            return Err(format!("非法会签岗位: {:?}", self.post));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(format!("非法会签空间 ID: {:?}", self.space_id));
        }
        if self.object.trim().is_empty() || self.object.len() > 128 {
            return Err(format!("会签对象非法: {:?}", self.object));
        }
        Ok(())
    }
}

/// 会签台账：按登记先后保存。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CountersignLedger {
    entries: Vec<CountersignRecord>,
}

impl CountersignLedger {
    pub fn empty() -> Self {
        Self::default()
    }

    /// 登记一条会签记录：校验字段后按先后追加，超过上限保留最近 `MAX_COUNTERSIGNS` 条。
    pub fn append(&mut self, record: CountersignRecord) -> Result<(), String> {
        record.validate()?;
        self.entries.push(record);
        if self.entries.len() > MAX_COUNTERSIGNS {
            self.entries.drain(..self.entries.len() - MAX_COUNTERSIGNS);
        }
        Ok(())
    }

    pub fn entries(&self) -> &[CountersignRecord] {
        &self.entries
    }

    /// 某会签对象的全部会签记录，按登记先后
    pub fn for_object(&self, object: &str) -> Vec<&CountersignRecord> {
        self.entries.iter().filter(|r| r.object == object).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(principal: &str, post: &str, space: &str, object: &str, ts_ms: u64) -> CountersignRecord {
        CountersignRecord {
            principal: principal.into(),
            post: post.into(),
            space_id: space.into(),
            object: object.into(),
            ts_ms,
        }
    }

    #[test]
    fn ledger_appends_and_queries_by_object() {
        let mut ledger = CountersignLedger::empty();
        ledger.append(record("carol", "qa", "proj-a", "wf-a", 10)).unwrap();
        ledger.append(record("bob", "qa", "proj-b", "wf-b", 20)).unwrap();
        ledger.append(record("dave", "qa", "proj-a", "wf-a", 30)).unwrap();

        assert_eq!(ledger.entries().len(), 3);
        let for_a: Vec<(&str, u64)> = ledger
            .for_object("wf-a")
            .into_iter()
            .map(|r| (r.principal.as_str(), r.ts_ms))
            .collect();
        assert_eq!(for_a, vec![("carol", 10), ("dave", 30)]);
        assert!(ledger.for_object("nope").is_empty());
    }

    #[test]
    fn ledger_validates_fields_and_caps_growth() {
        let mut ledger = CountersignLedger::empty();
        assert!(ledger.append(record("", "qa", "proj-a", "wf-a", 1)).is_err());
        assert!(ledger.append(record("carol", "QA", "proj-a", "wf-a", 1)).is_err());
        assert!(ledger.append(record("carol", "qa", "Proj", "wf-a", 1)).is_err());
        assert!(ledger.append(record("carol", "qa", "proj-a", " ", 1)).is_err());
        assert!(ledger.entries().is_empty());

        for i in 0..(MAX_COUNTERSIGNS + 3) {
            ledger.append(record("carol", "qa", "proj-a", "wf-a", i as u64)).unwrap();
        }
        assert_eq!(ledger.entries().len(), MAX_COUNTERSIGNS);
        assert_eq!(ledger.entries()[0].ts_ms, 3, "超过上限保留最近");
        assert_eq!(ledger.entries().last().unwrap().ts_ms, (MAX_COUNTERSIGNS + 2) as u64);
    }
}
