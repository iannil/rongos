//! 撤销水位（05.3）：撤权优先于备份恢复。
//! - 撤销以单调水位记录：按（组织、空间、主体、岗位）记 `revoked_through` 策略版本，
//!   只增不减；成员关系记录的策略版本不高于水位时不生效（撤销优先）。
//! - 岗位变化（成员关系删除/任期提前终止）经 `revoked_between` 比对新旧成员表得出，
//!   旧表在岗、新表不再持有（且不是原记录自然到期）的记录就是被撤销的岗位。
//! - 语义与系统层 A6 的 `revoked_through` 一致：撤销单调递增、恢复后撤销优先。
//!   恢复备份带来的低版本记录在重放/重载时被 `MembershipStore::retain_effective` 过滤，
//!   并由调用方留 `revoked` 审计。

use crate::ids::is_safe_id;
use crate::membership::{MembershipRecord, MembershipStore};
use serde::{Deserialize, Serialize};

/// 撤销键：一条成员关系除任期与策略版本外的身份维度。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevocationKey {
    pub organization: String,
    pub space: String,
    pub principal: String,
    pub post: String,
}

impl RevocationKey {
    pub fn of(record: &MembershipRecord) -> Self {
        Self {
            organization: record.organization.clone(),
            space: record.space.clone(),
            principal: record.principal.clone(),
            post: record.post.clone(),
        }
    }

    /// 键字段与成员关系同口径校验：组织/空间/岗位为安全 ID，主体名非空且不超长。
    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.organization, 48) {
            return Err(format!("非法组织 ID: {:?}", self.organization));
        }
        if !is_safe_id(&self.space, 48) {
            return Err(format!("非法空间 ID: {:?}", self.space));
        }
        if !is_safe_id(&self.post, 48) {
            return Err(format!("非法岗位: {:?}", self.post));
        }
        if self.principal.trim().is_empty() || self.principal.len() > 64 {
            return Err(format!("主体名非法: {:?}", self.principal));
        }
        Ok(())
    }
}

/// 一条撤销水位记录（快照与 WAL 的序列化形态）：撤销到 `revoked_through` 策略版本（含）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RevocationEntry {
    pub organization: String,
    pub space: String,
    pub principal: String,
    pub post: String,
    pub revoked_through: u64,
}

impl RevocationEntry {
    pub fn key(&self) -> RevocationKey {
        RevocationKey {
            organization: self.organization.clone(),
            space: self.space.clone(),
            principal: self.principal.clone(),
            post: self.post.clone(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.key().validate()?;
        if self.revoked_through == 0 {
            return Err("撤销水位必须不小于 1".into());
        }
        Ok(())
    }
}

/// 撤销水位：按撤销键升序保存的水位表。推进只增不减（单调）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RevocationWatermark {
    entries: Vec<RevocationEntry>,
}

impl RevocationWatermark {
    pub fn empty() -> Self {
        Self::default()
    }

    /// 从序列化条目恢复，校验字段并按撤销键排序去重（同键保留较大的水位）。
    pub fn from_entries(entries: Vec<RevocationEntry>) -> Result<Self, String> {
        let mut watermark = Self::empty();
        for entry in entries {
            entry.validate()?;
            watermark.advance(&entry.key(), entry.revoked_through);
        }
        Ok(watermark)
    }

    pub fn entries(&self) -> &[RevocationEntry] {
        &self.entries
    }

    /// 推进撤销水位到 `version`：只增不减，旧水位更高时不回退。返回水位是否有变化。
    pub fn advance(&mut self, key: &RevocationKey, version: u64) -> bool {
        match self.entries.binary_search_by(|e| e.key().cmp(key)) {
            Ok(i) if self.entries[i].revoked_through >= version => false,
            Ok(i) => {
                self.entries[i].revoked_through = version;
                true
            }
            Err(i) => {
                self.entries.insert(
                    i,
                    RevocationEntry {
                        organization: key.organization.clone(),
                        space: key.space.clone(),
                        principal: key.principal.clone(),
                        post: key.post.clone(),
                        revoked_through: version,
                    },
                );
                true
            }
        }
    }

    /// 该撤销键当前的水位（未撤销过为 0）
    pub fn revoked_through(&self, key: &RevocationKey) -> u64 {
        self.entries
            .binary_search_by(|e| e.key().cmp(key))
            .ok()
            .map(|i| self.entries[i].revoked_through)
            .unwrap_or(0)
    }

    /// 成员关系记录是否已被撤销：策略版本不高于水位即不生效
    pub fn is_revoked(&self, record: &MembershipRecord) -> bool {
        record.policy_version <= self.revoked_through(&RevocationKey::of(record))
    }
}

/// 岗位变化产生的撤销：`old` 里在岗（`now` 时刻任期有效）、`new` 里既没有原记录
/// （自然到期不算撤销）、也没有同一（组织、空间、主体、岗位）在岗且策略版本不更低的记录。
/// 任期提前终止、岗位变更、成员关系删除都会命中；续期与策略版本升级的重新授予不会。
pub fn revoked_between(old: &MembershipStore, new: &MembershipStore, now: u64) -> Vec<MembershipRecord> {
    old.records()
        .into_iter()
        .filter(|record| record.term.active(now) && !new.contains_exact(record) && !new.holds_post_at_least(record, now))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::membership::Term;
    use crate::space::{Space, SpaceKind, SpaceStore};
    use abi::Quota;

    fn space(id: &str, parent: Option<&str>, kind: SpaceKind) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: parent.map(Into::into),
            kind,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    fn record(space_id: &str, principal: &str, post: &str, version: u64) -> MembershipRecord {
        MembershipRecord {
            organization: "alpha".into(),
            space: space_id.into(),
            principal: principal.into(),
            post: post.into(),
            term: Term { not_before: 0, not_after: None },
            policy_version: version,
        }
    }

    fn env() -> (SpaceStore, MembershipStore) {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept", None, SpaceKind::Department)).unwrap();
        spaces.create(space("proj", Some("dept"), SpaceKind::Project)).unwrap();
        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "alpha", "dept").unwrap();
        (spaces, memberships)
    }

    #[test]
    fn watermark_is_monotonic_and_revocation_wins_over_restore() {
        let mut watermark = RevocationWatermark::empty();
        let key = RevocationKey::of(&record("proj", "alice", "qa", 1));
        assert_eq!(watermark.revoked_through(&key), 0);

        assert!(watermark.advance(&key, 2));
        assert!(!watermark.advance(&key, 1), "低版本不得回退水位");
        assert!(!watermark.advance(&key, 2), "同版本不重复推进");
        assert_eq!(watermark.revoked_through(&key), 2);
        assert!(watermark.advance(&key, 3));
        assert_eq!(watermark.revoked_through(&key), 3);

        // 恢复备份带来的低版本记录不生效；仅更高版本重新授予才生效
        assert!(watermark.is_revoked(&record("proj", "alice", "qa", 1)));
        assert!(watermark.is_revoked(&record("proj", "alice", "qa", 3)));
        assert!(!watermark.is_revoked(&record("proj", "alice", "qa", 4)));
        // 键是（组织、空间、主体、岗位）：别的岗位不受牵连
        assert!(!watermark.is_revoked(&record("proj", "alice", "pm", 1)));

        let restored = RevocationWatermark::from_entries(watermark.entries().to_vec()).unwrap();
        assert_eq!(restored, watermark);
    }

    #[test]
    fn watermark_rejects_malformed_entries() {
        let mut bad = RevocationEntry {
            organization: "alpha".into(),
            space: "proj".into(),
            principal: "alice".into(),
            post: "qa".into(),
            revoked_through: 0,
        };
        assert!(bad.validate().is_err());
        bad.revoked_through = 1;
        bad.organization = "Alpha".into();
        assert!(bad.validate().is_err());
        bad.organization = "alpha".into();
        bad.principal = "  ".into();
        assert!(bad.validate().is_err());
        assert!(RevocationWatermark::from_entries(vec![bad]).is_err());
    }

    #[test]
    fn revoked_between_detects_post_change_termination_and_deletion_but_not_renewal() {
        let (spaces, mut old) = env();
        old.add_membership(&spaces, record("proj", "alice", "qa", 1)).unwrap();
        old.add_membership(&spaces, record("proj", "carol", "qa", 1)).unwrap();
        old.add_membership(&spaces, record("proj", "erin", "dev", 1)).unwrap();

        // 新表：alice 的 qa 被删除；carol 提前终止任期；erin 续期（换任期同版本）；新增 dave
        let mut new = MembershipStore::empty();
        new.bind_department(&spaces, "alpha", "dept").unwrap();
        let mut ended = record("proj", "carol", "qa", 1);
        ended.term.not_after = Some(500);
        new.add_membership(&spaces, ended).unwrap();
        let mut renewed = record("proj", "erin", "dev", 1);
        renewed.term.not_after = Some(9_999);
        new.add_membership(&spaces, renewed).unwrap();
        new.add_membership(&spaces, record("proj", "dave", "pm", 1)).unwrap();

        let revoked = revoked_between(&old, &new, 1_000);
        let names: Vec<(&str, &str)> = revoked.iter().map(|r| (r.principal.as_str(), r.post.as_str())).collect();
        assert_eq!(names, vec![("alice", "qa"), ("carol", "qa")], "删除与提前终止撤销，续期不是撤销");

        // 自然到期不是撤销：原记录仍在（任期过期）
        let mut expired = MembershipStore::empty();
        expired.bind_department(&spaces, "alpha", "dept").unwrap();
        let mut old_a = MembershipStore::empty();
        old_a.bind_department(&spaces, "alpha", "dept").unwrap();
        let mut r = record("proj", "alice", "qa", 1);
        r.term.not_after = Some(500);
        old_a.add_membership(&spaces, r.clone()).unwrap();
        expired.add_membership(&spaces, r).unwrap();
        assert!(revoked_between(&old_a, &expired, 1_000).is_empty(), "原记录自然到期不得记为撤销");

        // 岗位变更只撤销旧岗位
        let mut moved = MembershipStore::empty();
        moved.bind_department(&spaces, "alpha", "dept").unwrap();
        moved.add_membership(&spaces, record("proj", "alice", "pm", 1)).unwrap();
        let revoked = revoked_between(&old, &moved, 1_000);
        assert!(revoked.iter().any(|r| r.principal == "alice" && r.post == "qa"));
        assert!(!revoked.iter().any(|r| r.post == "pm"));
    }

    #[test]
    fn retain_effective_drops_records_at_or_below_the_watermark() {
        let (spaces, mut memberships) = env();
        memberships.add_membership(&spaces, record("proj", "alice", "qa", 1)).unwrap();
        memberships.add_membership(&spaces, record("proj", "alice", "qa", 2)).unwrap();
        memberships.add_membership(&spaces, record("proj", "alice", "pm", 1)).unwrap();

        let mut watermark = RevocationWatermark::empty();
        watermark.advance(&RevocationKey::of(&record("proj", "alice", "qa", 1)), 2);

        let dropped = memberships.retain_effective(&watermark);
        assert_eq!(dropped.len(), 2, "版本 1 与 2 都不高于水位 2");
        assert!(dropped.iter().all(|r| r.post == "qa"));
        // 别的岗位不受牵连
        assert_eq!(memberships.records().len(), 1);
        assert_eq!(memberships.records()[0].post, "pm");
    }
}
