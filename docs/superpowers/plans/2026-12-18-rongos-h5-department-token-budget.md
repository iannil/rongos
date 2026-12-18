# 部门 Token 预算池与派发前余额校验（H5）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给每个部门空间一个累计 token 预算池，派发 Agent 前按"已用 + 在途占用 + 本次请求"校验余额，超额或读不到账本/底座时拒绝派发。

**Architecture:** 核心模块 `factory/core/src/budget.rs` 持有预算池、归档空间归属、严格账本读取与水位计算；池与归属随控制面状态进快照与 WAL。factoryd 在唯一的派发入口 `dispatch_task` 里调校验，并新增 `SpaceSetBudget`（设池）与 `SpaceBudget`（查水位）两个请求。gateway 不改，只读它的账本快照。

**Tech Stack:** Rust 2021，serde / serde_json，`abi`（`Aid`、`AgentInfo`、`AgentState`、`Quota`、错误码）。

**Spec:** 无独立规格文件。设计于 2026-12-18 在对话中确认，三处裁定均为：池用 `SpaceSetBudget` 请求设置（进 WAL、可审计、运行中可调）；没设池的部门不限、行为不变；账本或底座读不到时拒绝派发。

## Global Constraints

- 宿主侧不得新增任何执行命令的路径。新测试不注册任何工具插件；如确需插件，一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。
- 只许改这些文件：`factory/core/src/budget.rs`（新建）、`factory/core/src/lib.rs`、`factory/core/src/space.rs`、`factory/core/src/wal.rs`、`factory/daemon/src/lib.rs`、`factory/daemon/src/http.rs`，以及 Task 4 的门禁日志。不改 `main.rs`、不改 `gateway/`、不改任何既有集成测试文件、不改任何文档。
- 编译零警告：`cargo test` 输出里不得出现 `warning`。
- 不起真实进程，全部用进程内替身。
- 错误码固定：超额 `abi::EPERM`；底座或账本读不到 `abi::EAGAIN`；池有限但本次请求的 token 配额为 0 `abi::EINVAL`；空间不存在 `abi::ESRCH`。
- 没有池的部门行为与现在完全一致，且不做任何账本或底座读取。
- `factory/core/src/metrics.rs` 的 `read_gateway_space_tokens` 不改，度量仍允许降级为空表。
- 归档空间的历史消耗不退池。
- 提交信息只写主题行，不加任何署名行。
- 本机测试命令：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
- 容器门禁：`make test-cargo`

---

## File Structure

| 文件 | 责任 |
|---|---|
| `factory/core/src/budget.rs`（新建） | 预算池与归档归属的存储、严格账本读取、部门水位计算、启动告警用的"没有池的部门"列表 |
| `factory/core/src/space.rs` | 加 `SpaceStore::department_of`（祖先链的根） |
| `factory/core/src/wal.rs` | 快照加 `budgets` 字段；WAL 加 `BudgetSet`；`SpaceArchive` 重放时记归档归属 |
| `factory/daemon/src/lib.rs` | 服务持有预算池；两个新请求与 `FactoryResponse::Budget`；派发前校验；归档时记归属；启动告警 |
| `factory/daemon/src/http.rs` | 两个预算路由与请求体解析 |

---

### Task 1: 核心预算模块与持久化

**Files:**
- Create: `factory/core/src/budget.rs`
- Modify: `factory/core/src/lib.rs`、`factory/core/src/space.rs`、`factory/core/src/wal.rs`
- Test: `factory/core/src/budget.rs`（模块内单测）、`factory/core/src/wal.rs`（模块内单测）

**Interfaces:**
- Consumes: `SpaceStore`（`spaces` 字段、`create`、`get`）、`SpaceKind`、`abi::{Aid, AgentInfo, AgentState}`。
- Produces（Task 2 依赖，签名逐字照抄）:
  - `factory_core::budget::BudgetStore`：`pool(&self, department: &str) -> Option<u64>`、`set(&mut self, department: &str, token_budget: u64)`、`archive(&mut self, space_id: &str, department: &str)`；字段私有；派生 `Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq`。
  - `factory_core::budget::BudgetView { pub space_tokens: BTreeMap<String, u64>, pub used_by_aid: BTreeMap<Aid, u64> }`。
  - `factory_core::budget::read_budget_view(ledger_path: &Path) -> Result<BudgetView, String>`。
  - `factory_core::budget::BudgetStatus { pub department: String, pub pool: Option<u64>, pub used: u64, pub reserved: u64, pub available: Option<u64>, pub unbounded: Vec<Aid> }`；派生 `Serialize, Deserialize, Clone, Debug, PartialEq, Eq`。
  - `factory_core::budget::status(budgets: &BudgetStore, spaces: &SpaceStore, view: &BudgetView, live: &[AgentInfo], department: &str) -> BudgetStatus`。
  - `factory_core::budget::departments_without_pool(spaces: &SpaceStore, budgets: &BudgetStore) -> Vec<String>`。
  - `SpaceStore::department_of(&self, id: &str) -> Result<String, String>`。
  - `FactoryStateSnapshot.budgets: BudgetStore`（`#[serde(default)]`）。
  - `FactoryWalOp::BudgetSet { space_id: String, token_budget: u64 }`。

- [ ] **Step 1: 写失败的测试**

在 `factory/core/src/lib.rs` 的模块列表里按字母序加一行：

```rust
pub mod budget;
```

新建 `factory/core/src/budget.rs`，先只放下面这段测试（实现还没有，编译不过就是 RED）：

```rust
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
        budgets.set("dept-b", 0);
        assert_eq!(departments_without_pool(&s, &budgets), vec!["dept-a".to_string(), "dept-b".to_string()]);
    }
}
```

在 `factory/core/src/wal.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）加：

```rust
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
        value.as_object_mut().unwrap().remove("budgets");
        let snap: FactoryStateSnapshot = serde_json::from_value(value).unwrap();
        assert_eq!(snap.budgets, crate::budget::BudgetStore::default());
    }

    #[test]
    fn budget_set_survives_a_wal_round_trip() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let wal = FactoryWal::new(snap_path.clone(), 32);
        let mut state = FactoryStateSnapshot::default();
        state.spaces.create(budget_space("dept-a", None, SpaceKind::Department)).unwrap();
        state.budgets.set("dept-a", 50_000);
        wal.append(&state, &FactoryWalOp::BudgetSet { space_id: "dept-a".into(), token_budget: 50_000 }).unwrap();

        let recovered = FactoryWal::new(snap_path, 32).load().expect("加载应成功");
        assert_eq!(recovered.budgets.pool("dept-a"), Some(50_000));
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factory-core --offline`
Expected: 编译错误（`budget` 模块里的类型与函数不存在、`department_of`、`BudgetSet`、`budgets` 字段不存在）。

- [ ] **Step 3: 写实现**

`factory/core/src/space.rs`：在 `effective_quota` 之后加：

```rust
    /// 空间所属的部门空间（祖先链的根）
    pub fn department_of(&self, id: &str) -> Result<String, String> {
        let chain = self.lineage(id)?;
        Ok(chain[0].id.clone())
    }
```

`factory/core/src/budget.rs`：在 `mod tests` 之前加：

```rust
//! 部门 token 预算池（H5）：
//! - 每个部门空间一个累计 token 池；派发前按「已用 + 在途占用 + 本次请求」校验
//! - 已用取自 gateway 账本快照的 `space_tokens`，在途占用取自底座在跑 Agent 的剩余配额
//! - 归档空间的历史消耗不退池
//!
//! 账本读取是严格的：文件缺失或解析失败都返回 `Err`，调用方据此拒绝派发，
//! 不像度量那样降级为空表。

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
    /// 已归档空间 ID → 归档时所属的部门空间
    archived: BTreeMap<String, String>,
}

impl BudgetStore {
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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

/// 严格读取 gateway 账本快照：读不到或解析不了都返回 `Err`。
/// 不重放 `ledger.jsonl`：生产网关每笔变更都写快照（`compact_every = 1`）。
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

/// 一个部门的预算水位
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BudgetStatus {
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
            .filter(|(_, dept)| dept.as_str() == department)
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
        reserved = reserved.saturating_add(agent.quota.tokens.saturating_sub(spent));
    }
    unbounded.sort_unstable();
    let pool = budgets.pool(department);
    let available = pool.map(|p| p.saturating_sub(used.saturating_add(reserved)));
    BudgetStatus { department: department.to_string(), pool, used, reserved, available, unbounded }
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
```

`factory/core/src/wal.rs`：

1. 导入改成 `use crate::space::{Space, SpaceKind, SpaceStore};`，并加一行 `use crate::budget::BudgetStore;`。
2. `FactoryStateSnapshot` 在 `tickets` 之后加：

```rust
    /// 部门预算池与已归档空间的归属；旧快照没有这个字段。
    #[serde(default)]
    pub budgets: BudgetStore,
```

3. `FactoryWalOp` 在 `SpaceArchive` 之后加：

```rust
    /// 设置部门空间的 token 预算池（0 = 取消）
    BudgetSet { space_id: String, token_budget: u64 },
```

4. `apply` 里 `SpaceArchive` 臂改成：

```rust
            FactoryWalOp::SpaceArchive { space_id } => {
                // 归档前记下所属部门：账本里该空间的历史消耗仍计入部门预算池
                if let Ok(dept) = self.spaces.department_of(space_id) {
                    self.budgets.archive(space_id, &dept);
                }
                self.spaces.spaces.remove(space_id);
            }
```

5. `apply` 里 `SpaceArchive` 臂之后加：

```rust
            FactoryWalOp::BudgetSet { space_id, token_budget } => {
                match self.spaces.get(space_id) {
                    None => return Err(format!("预算池记录的空间不存在: {space_id}")),
                    Some(sp) if sp.kind != SpaceKind::Department => {
                        return Err(format!("预算池只能设在部门空间上: {space_id}"));
                    }
                    Some(_) => self.budgets.set(space_id, *token_budget),
                }
            }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core --offline`
Expected: 全部通过，输出无 `warning`。新增 14 条通过（budget 10 条、wal 4 条）。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/budget.rs factory/core/src/lib.rs factory/core/src/space.rs factory/core/src/wal.rs
git commit -m "feat(factory-core): add the department token budget store"
```

---

### Task 2: factoryd 派发前校验、两个请求与启动告警

**Files:**
- Modify: `factory/daemon/src/lib.rs`
- Test: `factory/daemon/src/lib.rs`（`mod tests` 内）

**Interfaces:**
- Consumes: Task 1 的全部产出。
- Produces（Task 3 依赖）: `FactoryRequest::SpaceBudget { space_id: String }`、`FactoryRequest::SpaceSetBudget { space_id: String, token_budget: u64 }`、`FactoryResponse::Budget(BudgetStatus)`。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/lib.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）加：

```rust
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
        let admitted = handles.into_iter().filter(|h| h.join().unwrap()).count();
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
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline`
Expected: 编译错误（`SpaceSetBudget`、`SpaceBudget`、`check_budget`、`budgets` 字段不存在）。

- [ ] **Step 3: 写实现**

`factory/daemon/src/lib.rs`，按下列锚点逐处修改：

1. 导入：在 `use factory_core::space::{cap_quota, Space, SpaceStore};` 上方加一行 `use factory_core::budget::{self, BudgetStatus, BudgetStore};`，并把 space 那行改成 `use factory_core::space::{cap_quota, Space, SpaceKind, SpaceStore};`。

2. `FactoryRequest`：在 `SpaceEffectiveQuota { space_id: String },` 之后加：

```rust
    /// 查询空间所属部门的预算池水位
    SpaceBudget { space_id: String },
    /// 设置部门空间的 token 预算池（0 = 取消池）
    SpaceSetBudget { space_id: String, token_budget: u64 },
```

3. `required_action`：在 `SpaceList | SpaceEffectiveQuota { .. }` 那一臂之后加两臂：

```rust
        FactoryRequest::SpaceBudget { .. } => Some((Action::MetricsRead, "budget:read".into())),
        FactoryRequest::SpaceSetBudget { space_id, .. } => {
            Some((Action::SpaceManage, format!("budget:{space_id}")))
        }
```

4. `FactoryResponse`：在 `EffectiveQuota(Quota),` 之后加：

```rust
    Budget(BudgetStatus),
```

5. `FactoryService` 结构体：在 `pub tickets: TicketStore,` 之后加：

```rust
    pub budgets: BudgetStore,
```

6. `with_executor`：在 `Ok(Self {` 之前加启动告警：

```rust
        for id in budget::departments_without_pool(&recovered.spaces, &recovered.budgets) {
            eprintln!("factoryd: 部门空间 {id} 没有预算池，token 消耗没有总量上限");
        }
```

并在 `Ok(Self {` 里 `tickets: recovered.tickets,` 之后加 `budgets: recovered.budgets,`。

7. `snapshot`：在 `tickets: self.tickets.clone(),` 之后加 `budgets: self.budgets.clone(),`。

8. `dispatch_inner`：在 `SpaceEffectiveQuota` 臂之后加两臂：

```rust
            FactoryRequest::SpaceBudget { space_id } => match self.budget_status(&space_id) {
                Ok(st) => FactoryResponse::Budget(st),
                Err(resp) => resp,
            },
            FactoryRequest::SpaceSetBudget { space_id, token_budget } => {
                self.space_set_budget(&space_id, token_budget)
            }
```

9. `SpaceArchive` 臂：在 `self.spaces.spaces.remove(&space_id);` 之前加：

```rust
                // 归档前记下所属部门：账本里该空间的历史消耗仍计入部门预算池
                if let Ok(dept) = self.spaces.department_of(&space_id) {
                    self.budgets.archive(&space_id, &dept);
                }
```

10. 在 `dispatch_task` 之前加三个方法：

```rust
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
```

11. `dispatch_task`：在 `extra_quota` 封顶之后（`let assets = match self.spaces.effective_shared_assets(space_id) {` 之前）加：

```rust
        if let Err(resp) = self.check_budget(space_id, effective_quota.tokens) {
            return resp;
        }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过，输出无 `warning`。本任务新增 14 条测试通过。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "fix(factoryd): check the department token budget before dispatch"
```

---

### Task 3: HTTP 门户的两个预算路由

**Files:**
- Modify: `factory/daemon/src/http.rs`
- Test: `factory/daemon/src/http.rs`（`mod tests` 内）

**Interfaces:**
- Consumes: Task 2 的 `FactoryRequest::SpaceBudget`、`FactoryRequest::SpaceSetBudget`。
- Produces: 无（对 Task 4 无接口）。

- [ ] **Step 1: 写失败的测试**

`factory/daemon/src/http.rs` 的 `mod tests` 里，把导入行改成 `use super::{is_loopback, parse_budget_request, read_http, status_for_resp, ReadError, PORTAL_HTML};`，并加：

```rust
    #[test]
    fn budget_routes_parse_their_bodies() {
        use crate::FactoryRequest;
        match parse_budget_request(r#"{"space_id":"dept-x"}"#, false) {
            Ok(FactoryRequest::SpaceBudget { space_id }) => assert_eq!(space_id, "dept-x"),
            other => panic!("{other:?}"),
        }
        match parse_budget_request(r#"{"space_id":"dept-x","token_budget":50000}"#, true) {
            Ok(FactoryRequest::SpaceSetBudget { space_id, token_budget }) => {
                assert_eq!(space_id, "dept-x");
                assert_eq!(token_budget, 50_000);
            }
            other => panic!("{other:?}"),
        }
        // 缺 token_budget、负数、小数、坏 JSON 都报错；不默认成 0（0 是"取消池"）
        for body in [
            r#"{"space_id":"dept-x"}"#,
            r#"{"space_id":"dept-x","token_budget":-1}"#,
            r#"{"space_id":"dept-x","token_budget":1.5}"#,
            "not json",
        ] {
            assert!(parse_budget_request(body, true).is_err(), "{body}");
        }
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline`
Expected: 编译错误（`parse_budget_request` 不存在）。

- [ ] **Step 3: 写实现**

在 `status_for_resp` 之后加：

```rust
/// 两个预算路由的请求体解析（纯函数）。`set = false` 是查询，`set = true` 是设池：
/// `token_budget` 缺失或不是非负整数时报错，不默认成 0（0 是"取消池"）。
fn parse_budget_request(body: &str, set: bool) -> Result<FactoryRequest, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("预算请求 JSON 非法: {e}"))?;
    let space_id = v["space_id"].as_str().unwrap_or("").to_string();
    if !set {
        return Ok(FactoryRequest::SpaceBudget { space_id });
    }
    let token_budget = v["token_budget"].as_u64().ok_or("token_budget 必须是非负整数")?;
    Ok(FactoryRequest::SpaceSetBudget { space_id, token_budget })
}
```

在路由 `match (method.as_str(), path.as_str())` 里，`("POST", "/api/v1/spaces")` 臂之后加两臂：

```rust
                    ("POST", "/api/v1/spaces/budget") => parse_budget_request(&body, false),
                    ("POST", "/api/v1/spaces/budget/set") => parse_budget_request(&body, true),
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过，输出无 `warning`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/http.rs
git commit -m "feat(factoryd): expose the budget routes on the HTTP portal"
```

---

### Task 4: 容器门禁日志

**Files:**
- Create: `docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log`

**Interfaces:**
- Consumes: Task 1–3 的代码树。
- Produces: 无。

- [ ] **Step 1: 确认工作树干净**

Run: `git status --porcelain --untracked-files=no`
Expected: 无输出。

- [ ] **Step 2: 跑容器门禁并存档**

```bash
{
  echo "commit=$(git rev-parse HEAD)"
  echo "tree=$(git rev-parse 'HEAD^{tree}')"
  echo "date=$(date -u +%FT%TZ)"
  echo "--- git status --porcelain"
  git status --porcelain
  echo "--- make test-cargo"
  make test-cargo 2>&1
  echo "exit=$?"
} > docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log
```

Expected: 末行 `exit=0`；全部 `test result` 行合计 0 failed；输出无 `warning`。

- [ ] **Step 3: 核对日志**

Run: `grep -c "test result" docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log; grep -n "FAILED\|panicked\|warning" docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log | head; tail -1 docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log`
Expected: 无失败、无警告，末行 `exit=0`。

- [ ] **Step 4: 提交**

```bash
git add docs/superpowers/audits/evidence/h5-fix-make-test-cargo-2026-12-18.log
git commit -m "test(factoryd): archive the container gate for the H5 fix"
```

---

## 完成定义

- 本机四包全绿、零警告；容器门禁 `exit=0` 且日志已存档。
- 没有池的部门：派发行为与改动前完全一致，不读账本、不查底座。
- 有池的部门：超额拒绝（EPERM）、账本或底座读不到拒绝（EAGAIN）、被拒的派发不拉起 Agent、工单不留记录。
- 归档空间的历史消耗仍计入部门池。
- 预算的设置、查询经 UDS 与 HTTP 门户都可用；设置需要 `SpaceManage`、查询需要 `MetricsRead`；设置进 WAL，重启后仍在。
- 残余风险（写进审计报告，不在本计划内修）：网关崩溃在"写日志、未写快照"窗口内快照少算；Agent 退出后僵尸记录约 10 秒内仍占额度，预算紧时阶段推进或重试可能短暂被拒；池只统计经 factoryd 派发且带 `rongos.space` 标签的 Agent；归档部门空间留下的孤儿空间不计入任何部门；池没有周期概念，用完由管理员调高；`SpaceSetBudget` 设 0 是取消池。
