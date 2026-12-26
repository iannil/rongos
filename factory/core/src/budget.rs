//! 部门 token 预算池（H5）：
//! - 每个部门空间一个累计 token 池；派发前按「已用 + 在途占用 + 本次请求」校验
//! - 在线已用来自 gateway 受信投影，在途占用来自已与注册证明核对的剩余配额
//! - 归档空间的历史消耗不退池
//!
//! 旧快照只供历史导入；在线校验和预留由 factoryd::usage 串行执行。

use crate::space::{SpaceKind, SpaceStore};
use abi::{AgentInfo, AgentState, Aid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// 部门预算池与已归档空间的归属。随控制面状态一起持久化。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BudgetStore {
    /// 部门空间 ID → token 池；0 与缺省都表示没有池
    pools: BTreeMap<String, u64>,
    /// 与工具授权同笔 WAL 提交。只记录请求指纹和已绑定的 AID，不恢复已撤销的权限。
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) dispatch_grants: BTreeSet<(Aid, String)>,
    /// 已归档空间 ID → 归档时所属的部门空间
    archived: BTreeMap<String, String>,
}

impl BudgetStore {
    pub fn grant_committed(&self, aid: Aid, fingerprint: &str) -> bool {
        self.dispatch_grants.contains(&(aid, fingerprint.to_owned()))
    }

    /// 部门的 token 池；没有池或池为 0 时返回 `None`
    pub fn pool(&self, department: &str) -> Option<u64> {
        self.pools.get(department).copied().filter(|p| *p != 0)
    }

    /// 设池；0 表示取消池
    pub fn set(&mut self, department: &str, token_budget: u64) {
        if token_budget == 0 {
            self.pools.remove(department);
        } else {
            self.pools.insert(department.to_string(), token_budget);
        }
    }

    /// 记下归档空间所属的部门
    pub fn archive(&mut self, space_id: &str, department: &str) {
        self.archived.insert(space_id.to_string(), department.to_string());
    }

    /// 归档时所属的部门
    pub fn archived_department(&self, space_id: &str) -> Option<&str> {
        self.archived.get(space_id).map(String::as_str)
    }
}

/// 预算判断要用的两张账本表
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BudgetView {
    /// 空间 ID → 累计消耗
    pub space_tokens: BTreeMap<String, u64>,
    /// aid → 该账户累计消耗
    pub used_by_aid: BTreeMap<Aid, u64>,
}

#[derive(Deserialize)]
struct LedgerSnapshot {
    #[serde(default)]
    space_tokens: BTreeMap<String, u64>,
    #[serde(default)]
    accounts: BTreeMap<Aid, AccountUsed>,
}

#[derive(Deserialize)]
struct AccountUsed {
    #[serde(default)]
    used_tokens: u64,
}

/// 仅用于历史导入。旧快照允许缺表，没有来源、时效或实例证明，不能用于在线准入或展示。
pub fn read_budget_view(ledger_path: &Path) -> Result<BudgetView, String> {
    let text = std::fs::read_to_string(ledger_path)
        .map_err(|e| format!("读取 gateway 账本 {} 失败: {e}", ledger_path.display()))?;
    let snap: LedgerSnapshot = serde_json::from_str(&text)
        .map_err(|e| format!("解析 gateway 账本 {} 失败: {e}", ledger_path.display()))?;
    Ok(BudgetView {
        space_tokens: snap.space_tokens,
        used_by_aid: snap.accounts.into_iter().map(|(aid, a)| (aid, a.used_tokens)).collect(),
    })
}

/// 缺省用于旧响应及离线计算；不能用本地读取时刻给缓存续期。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UsageStatus {
    Fresh,
    Stale,
    #[default]
    Unavailable,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsageStamp {
    pub status: UsageStatus,
    pub epoch: Option<u64>,
    pub seq: Option<u64>,
    pub sampled_ms: Option<u64>,
    pub expires_ms: Option<u64>,
}

/// 一个部门的预算水位
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BudgetStatus {
    #[serde(default)]
    pub usage: UsageStamp,
    pub department: String,
    /// 池；`None` 表示未设池（不限）
    pub pool: Option<u64>,
    /// 账本里本部门全部空间（含已归档）的累计消耗
    pub used: u64,
    /// 本部门在途 Agent 的剩余配额之和
    pub reserved: u64,
    /// 池 − 已用 − 占用，饱和到 0；未设池时为 `None`
    pub available: Option<u64>,
    /// 本部门单 Agent 配额为 0（不限）的活体 Agent；有它们在，池无法担保任何派发
    pub unbounded: Vec<Aid>,
}

/// 计入部门池的空间：当前子树内的全部空间，加上归档时属于该部门的空间。
/// 归档条目只在空间不在树里时生效；ID 被复用后，它的消耗改记到当前所属部门。
/// 父空间缺失的孤儿空间不属于任何部门。
pub fn department_members(spaces: &SpaceStore, budgets: &BudgetStore, department: &str) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = spaces
        .spaces
        .keys()
        .filter(|id| spaces.department_of(id.as_str()).as_deref() == Ok(department))
        .cloned()
        .collect();
    out.extend(
        budgets
            .archived
            .iter()
            .filter(|(id, dept)| dept.as_str() == department && !spaces.spaces.contains_key(id.as_str()))
            .map(|(id, _)| id.clone()),
    );
    out
}

/// 部门预算水位。`live` 是底座列出的全部 Agent；`Dead` 的不计。
pub fn status(
    budgets: &BudgetStore,
    spaces: &SpaceStore,
    view: &BudgetView,
    live: &[AgentInfo],
    department: &str,
) -> BudgetStatus {
    status_with_pending(budgets, spaces, view, live, department, &BTreeMap::new())
}

/// 末笔可透支。预扣未入账，因此既不得双计，也不能因超过剩余额度而漏计。
pub fn status_with_pending(
    budgets: &BudgetStore,
    spaces: &SpaceStore,
    view: &BudgetView,
    live: &[AgentInfo],
    department: &str,
    pending: &BTreeMap<Aid,u64>,
) -> BudgetStatus {
    let members = department_members(spaces, budgets, department);
    let used = members
        .iter()
        .fold(0u64, |acc, id| acc.saturating_add(view.space_tokens.get(id).copied().unwrap_or(0)));
    let mut reserved = 0u64;
    let mut unbounded = Vec::new();
    for agent in live {
        if agent.state == AgentState::Dead {
            continue;
        }
        let Some(space) = agent.labels.get("rongos.space") else {
            continue;
        };
        if !members.contains(space) {
            continue;
        }
        if agent.quota.tokens == 0 {
            unbounded.push(agent.aid);
            continue;
        }
        let spent = view.used_by_aid.get(&agent.aid).copied().unwrap_or(0);
        let held = pending.get(&agent.aid).copied().unwrap_or_default();
        reserved = reserved.saturating_add(agent.quota.tokens.saturating_sub(spent).max(held));
    }
    unbounded.sort_unstable();
    let pool = budgets.pool(department);
    let available = pool.map(|p| p.saturating_sub(used.saturating_add(reserved)));
    BudgetStatus { usage: UsageStamp::default(), department: department.to_string(), pool, used, reserved, available, unbounded }
}

/// 还没有预算池的部门空间，按 ID 升序
pub fn departments_without_pool(spaces: &SpaceStore, budgets: &BudgetStore) -> Vec<String> {
    spaces
        .spaces
        .values()
        .filter(|sp| sp.kind == SpaceKind::Department && budgets.pool(&sp.id).is_none())
        .map(|sp| sp.id.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{Space, SpaceKind};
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

    /// dept-a → proj-a → rel-a，另有一个独立的 dept-b
    fn store() -> SpaceStore {
        let mut s = SpaceStore::default();
        s.create(space("dept-a", None, SpaceKind::Department)).unwrap();
        s.create(space("proj-a", Some("dept-a"), SpaceKind::Project)).unwrap();
        s.create(space("rel-a", Some("proj-a"), SpaceKind::Release)).unwrap();
        s.create(space("dept-b", None, SpaceKind::Department)).unwrap();
        s
    }

    fn agent(aid: Aid, space: &str, tokens: u64, state: AgentState) -> AgentInfo {
        AgentInfo {
            aid,
            parent: 0,
            name: format!("a{aid}"),
            state,
            quota: Quota { tokens, ..Quota::unspecified() },
            pid: None,
            exit: None,
            labels: BTreeMap::from([("rongos.space".to_string(), space.to_string())]),
        }
    }

    fn ledger_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rongos-fcore-budget-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("ledger.json")
    }

    #[test]
    fn department_of_returns_the_lineage_root() {
        let s = store();
        assert_eq!(s.department_of("rel-a").unwrap(), "dept-a");
        assert_eq!(s.department_of("dept-b").unwrap(), "dept-b");
        assert!(s.department_of("nope").is_err());
    }

    #[test]
    fn department_members_cover_the_subtree_and_archived_spaces() {
        let mut s = store();
        let mut budgets = BudgetStore::default();
        assert_eq!(
            department_members(&s, &budgets, "dept-a"),
            BTreeSet::from(["dept-a".to_string(), "proj-a".to_string(), "rel-a".to_string()])
        );
        // 归档 rel-a：它不再在树里，但归属仍在，消耗照常计入 dept-a
        s.spaces.remove("rel-a");
        budgets.archive("rel-a", "dept-a");
        assert!(department_members(&s, &budgets, "dept-a").contains("rel-a"));
        assert_eq!(department_members(&s, &budgets, "dept-b"), BTreeSet::from(["dept-b".to_string()]));
        // 父空间缺失的孤儿空间不属于任何部门
        s.spaces.insert("proj-x".into(), space("proj-x", Some("gone"), SpaceKind::Project));
        assert!(!department_members(&s, &budgets, "dept-a").contains("proj-x"));
        assert!(!department_members(&s, &budgets, "dept-b").contains("proj-x"));
        // ID 被复用：归档条目失效，消耗改记到当前所属部门
        s.create(space("rel-a", Some("dept-b"), SpaceKind::Project)).unwrap();
        assert!(!department_members(&s, &budgets, "dept-a").contains("rel-a"));
        assert!(department_members(&s, &budgets, "dept-b").contains("rel-a"));
        budgets.archive("rel-a", "dept-b");
        s.spaces.remove("rel-a");
        assert!(!department_members(&s, &budgets, "dept-a").contains("rel-a"));
        assert!(department_members(&s, &budgets, "dept-b").contains("rel-a"));
    }

    #[test]
    fn read_budget_view_is_strict() {
        let path = ledger_path("strict");
        // 文件不存在
        let err = read_budget_view(&path).unwrap_err();
        assert!(err.contains("ledger.json"), "{err}");
        // 不是合法 JSON
        std::fs::write(&path, "{\"space_tokens\": [").unwrap();
        assert!(read_budget_view(&path).is_err());
        // 字段类型不对
        std::fs::write(&path, r#"{"space_tokens":[]}"#).unwrap();
        assert!(read_budget_view(&path).is_err());
        // 缺字段：两张表都为空
        std::fs::write(&path, "{}").unwrap();
        assert_eq!(read_budget_view(&path).unwrap(), BudgetView::default());
        // 正常账本：未知字段忽略，只取两张表
        std::fs::write(
            &path,
            r#"{"accounts":{"1":{"parent":0,"remaining":5000,"labels":{"rongos.space":"dept-a"},"used_tokens":15000},"2":{"used_tokens":7}},"space_tokens":{"dept-a":15000},"future_field":true}"#,
        )
        .unwrap();
        let view = read_budget_view(&path).unwrap();
        assert_eq!(view.space_tokens.get("dept-a"), Some(&15_000));
        assert_eq!(view.used_by_aid.get(&1), Some(&15_000));
        assert_eq!(view.used_by_aid.get(&2), Some(&7));
    }

    #[test]
    fn f02_pending_is_covered_even_beyond_the_remaining_limit() {
        let s = store();
        let mut budgets = BudgetStore::default();
        budgets.set("dept-a",100);
        let live = [agent(8,"proj-a",50,AgentState::Running)];
        for (spent, pending, reserved) in [(20,10,30),(20,35,35),(51,5,5),(51,0,0)] {
            let view = BudgetView { space_tokens:[("proj-a".to_owned(),spent)].into(), used_by_aid:[(8,spent)].into() };
            let st = status_with_pending(&budgets,&s,&view,&live,"dept-a",&[(8,pending)].into());
            assert_eq!((st.reserved,st.available),(reserved,Some(100-spent-reserved)));
        }
    }

    #[test]
    fn status_counts_spent_tokens_once() {
        let s = store();
        let mut budgets = BudgetStore::default();
        budgets.set("dept-a", 100);
        let view = BudgetView {
            space_tokens: BTreeMap::from([("proj-a".to_string(), 30), ("dept-b".to_string(), 999)]),
            used_by_aid: BTreeMap::from([(1, 10)]),
        };
        let live = vec![
            agent(1, "proj-a", 40, AgentState::Running),  // 剩余 30
            agent(2, "dept-b", 50, AgentState::Running),  // 别的部门，不计
            agent(3, "dept-a", 20, AgentState::Dead),     // 已回收，不计
            agent(4, "rel-a", 20, AgentState::Zombie),    // 僵尸记录仍在，占用 20
            agent(5, "dept-a", 20, AgentState::Suspended { deep: true }), // 挂起仍占 20
        ];
        let st = status(&budgets, &s, &view, &live, "dept-a");
        assert_eq!(st.department, "dept-a");
        assert_eq!(st.pool, Some(100));
        assert_eq!(st.used, 30);
        assert_eq!(st.reserved, 70);
        assert_eq!(st.available, Some(0));
        assert!(st.unbounded.is_empty());
    }

    #[test]
    fn status_ignores_agents_without_a_space_label() {
        let s = store();
        let budgets = BudgetStore::default();
        let mut stray = agent(9, "dept-a", 20, AgentState::Running);
        stray.labels.clear();
        let st = status(&budgets, &s, &BudgetView::default(), &[stray], "dept-a");
        assert_eq!(st.reserved, 0);
    }

    #[test]
    fn status_reports_unbounded_live_agents() {
        let s = store();
        let mut budgets = BudgetStore::default();
        budgets.set("dept-a", 100);
        let live = vec![
            agent(8, "dept-a", 0, AgentState::Running),
            agent(7, "proj-a", 0, AgentState::Suspended { deep: false }),
            agent(6, "dept-a", 0, AgentState::Dead),
        ];
        let st = status(&budgets, &s, &BudgetView::default(), &live, "dept-a");
        assert_eq!(st.unbounded, vec![7, 8]);
        assert_eq!(st.reserved, 0);
    }

    #[test]
    fn status_without_a_pool_has_no_available() {
        let s = store();
        let budgets = BudgetStore::default();
        let view = BudgetView { space_tokens: BTreeMap::from([("dept-a".to_string(), 5)]), ..BudgetView::default() };
        let st = status(&budgets, &s, &view, &[], "dept-a");
        assert_eq!(st.pool, None);
        assert_eq!(st.available, None);
        assert_eq!(st.used, 5);
    }

    #[test]
    fn status_saturates_instead_of_overflowing() {
        let s = store();
        let mut budgets = BudgetStore::default();
        budgets.set("dept-a", 100);
        let view = BudgetView { space_tokens: BTreeMap::from([("dept-a".to_string(), u64::MAX)]), ..BudgetView::default() };
        let st = status(&budgets, &s, &view, &[agent(1, "dept-a", u64::MAX, AgentState::Running)], "dept-a");
        assert_eq!(st.used, u64::MAX);
        assert_eq!(st.reserved, u64::MAX);
        assert_eq!(st.available, Some(0));
    }

    #[test]
    fn set_removes_the_pool_at_zero() {
        let mut budgets = BudgetStore::default();
        assert_eq!(budgets.pool("dept-a"), None);
        budgets.set("dept-a", 50);
        assert_eq!(budgets.pool("dept-a"), Some(50));
        budgets.set("dept-a", 0);
        assert_eq!(budgets.pool("dept-a"), None);
    }

    #[test]
    fn departments_without_pool_lists_only_departments() {
        let s = store();
        let mut budgets = BudgetStore::default();
        budgets.set("dept-a", 50);
        assert_eq!(departments_without_pool(&s, &budgets), vec!["dept-b".to_string()]);
        budgets.set("dept-a", 0);
        assert_eq!(departments_without_pool(&s, &budgets), vec!["dept-a".to_string(), "dept-b".to_string()]);
    }
}
