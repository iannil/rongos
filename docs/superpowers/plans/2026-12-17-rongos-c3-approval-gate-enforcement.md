# C3 审批门禁由流程强制 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 阶段 Agent 没有正常退出、或门禁阶段没有人工审批，工单就推不动；审批只恢复在途挂起的 Agent，不再顺手推进；阶段失败可以重试；阶段提示带上描述、产物与上一阶段输出尾部。

**Architecture:** `factory-core` 给 `WorkItem` 加 `last_exit`（按 aid 绑定的退出记录）并新增 WAL op `WorkflowRecordExit`；`RuntimeClient` 加阻塞 `wait`。`factoryd` 每次派发阶段 Agent 后起一个等待线程，Agent 退出时把退出状态写进工单与 WAL；请求路径用 `stage_outcome` 判定（优先读记录，其次 `info` 兜底）。推进、审批、挂起、重试四个入口都按 `stage_outcome` 裁决。

**Tech Stack:** Rust 2021；`abi`（`AgentState` / `ExitStatus` / `ExitReason` / `EAGAIN` / `EINVAL` / `ESRCH` / `EPERM`）；`std::sync::{Arc, Mutex, Weak, Condvar}`；`std::thread`。

## Global Constraints

- 规格：`docs/superpowers/specs/2026-12-17-rongos-c3-approval-gate-enforcement-design.md`，本计划不得偏离。
- 分支 `fix/c3-approval-gate-enforcement`，基线 `fix/c2-control-plane-auth` `fa3b7aa`。每个任务结束提交一次，不合并、不推送。
- 状态枚举不变；正常退出定义为 `code == Some(0)` 且 `signal == None`。
- 错误码：运行中 / 挂起中 / 退出状态未知用 `abi::EAGAIN`；异常退出与状态不允许用 `abi::EINVAL`；工单不存在用 `abi::ESRCH`；越权用 `abi::EPERM`。
- 等待线程不得在持有服务锁时调用 `runtime.wait`；只允许短暂持锁写回。
- 阶段提示里的日志尾部是上一阶段 LLM 的输出，只截断（最后 40 行、最多 4000 字符），不净化。
- 宿主侧不得新增任何执行命令的路径。
- 验证命令：macOS 本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`；容器 `make test-cargo`（`agentd` 测试只能在 Linux 跑）。

## 与规格的偏差

- `MockRuntimeClient` 多一个 `log_texts` 表（规格只写了 `infos` 与 `exit_cv`），用于单测提示里的日志尾部与 4000 字符截断。

---

### Task 1: `factory-core` 退出记录与 WAL

**Files:**
- Modify: `factory/core/src/workflow.rs`
- Modify: `factory/core/src/wal.rs`
- Modify: `factory/daemon/src/lib.rs:1007`（`WorkItem` 字面量加 `last_exit: None`）
- Modify: `agentd/tests/p4_web_portal_api.rs:81`（同上）

**Interfaces:**
- Consumes: `abi::{Aid, ExitReason}`。
- Produces: `factory_core::workflow::AgentExit { aid: Aid, code: Option<i32>, signal: Option<i32>, reason: ExitReason }`（`Copy`）；`WorkItem.last_exit: Option<AgentExit>`；`FactoryWalOp::WorkflowRecordExit { id: String, exit: Option<AgentExit> }`。Task 3–5 依赖这三者。

- [ ] **Step 1: 写失败的测试**

`factory/core/src/workflow.rs` 的 `mod tests` 里，在 `five_stage_progression_order_and_persistence` 的 `WorkItem { ... }` 字面量末尾加一行 `last_exit: None,`，并追加：

```rust
    #[test]
    fn work_item_without_last_exit_deserialises_and_with_exit_round_trips() {
        let legacy = r#"{"id":"req-002","space_id":"s","title":"t","description":"d","workspace":"/w","line":"main","current_stage":"project_mgmt","status":{"running":{"aid":3}}}"#;
        let mut item: WorkItem = serde_json::from_str(legacy).unwrap();
        assert_eq!(item.last_exit, None, "旧状态文件没有 last_exit 时必须默认为 None");

        item.last_exit = Some(AgentExit { aid: 3, code: Some(0), signal: None, reason: ExitReason::Normal });
        let text = serde_json::to_string(&item).unwrap();
        assert_eq!(serde_json::from_str::<WorkItem>(&text).unwrap(), item);
    }
```

`factory/core/src/wal.rs` 的 `mod tests` 里，把 `use abi::Quota;` 改成：

```rust
    use abi::Quota;
    use crate::workflow::AgentExit;
    use std::collections::BTreeMap;
```

并追加：

```rust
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
        let recovered = FactoryWal::new(snap_path.clone(), 100).load();
        assert_eq!(recovered.workflows.get("wf-exit").unwrap().last_exit, Some(exit));

        wal.append(&state, &FactoryWalOp::WorkflowRecordExit { id: "wf-exit".into(), exit: None })
            .unwrap();
        let cleared = FactoryWal::new(snap_path, 100).load();
        assert_eq!(cleared.workflows.get("wf-exit").unwrap().last_exit, None, "None 用于重试时清除旧记录");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factory-core --offline`
Expected: FAIL —— `AgentExit` 未定义、`last_exit` 字段不存在、`WorkflowRecordExit` 变体不存在。

- [ ] **Step 3: 实现**

`factory/core/src/workflow.rs`：把 `use abi::Aid;` 改成 `use abi::{Aid, ExitReason};`；在 `WorkItem` 定义之前加：

```rust
/// 阶段 Agent 的退出记录（按 aid 绑定：aid 与当前阶段不符时视为没有记录）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentExit {
    pub aid: Aid,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: ExitReason,
}
```

在 `WorkItem` 的 `pub status: WorkItemStatus,` 之后加：

```rust
    /// 当前阶段 Agent 的退出状态
    #[serde(default)]
    pub last_exit: Option<AgentExit>,
```

`factory/core/src/wal.rs`：把 `use crate::workflow::{ArtifactRef, StageEvent, WorkItem, WorkItemStatus, WorkflowStore};` 改成：

```rust
use crate::workflow::{AgentExit, ArtifactRef, StageEvent, WorkItem, WorkItemStatus, WorkflowStore};
```

在 `WorkflowRecordArtifact { ... },` 之后加变体：

```rust
    /// 记录或清除（`exit: None`）当前阶段 Agent 的退出状态
    WorkflowRecordExit {
        id: String,
        exit: Option<AgentExit>,
    },
```

在 `apply` 的 `WorkflowRecordArtifact` 分支之后加：

```rust
            FactoryWalOp::WorkflowRecordExit { id, exit } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    w.last_exit = *exit;
                }
            }
```

`factory/daemon/src/lib.rs` 的 `workflow_create` 里，`WorkItem { ... }` 字面量的 `history: vec![...],` 之后加 `last_exit: None,`。
`agentd/tests/p4_web_portal_api.rs` 的 `WorkItem { ... }` 字面量的 `history: vec![],` 之后加 `last_exit: None,`。

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`
Expected: PASS（`factoryd` 的单测此时仍按旧推进逻辑通过）。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/workflow.rs factory/core/src/wal.rs factory/daemon/src/lib.rs agentd/tests/p4_web_portal_api.rs
git commit -m "feat(factory-core): record the stage agent exit status on the work item and in the WAL"
```

---

### Task 2: `RuntimeClient::wait` 与 Mock 扩展

**Files:**
- Modify: `factory/core/src/runtime.rs`
- Modify: `factory/daemon/tests/c2_control_plane_auth.rs:27`（`FakeRuntime` 补 `wait`）

**Interfaces:**
- Consumes: `abi::{AgentInfo, AgentState, ExitReason, ExitStatus}`。
- Produces: `RuntimeClient::wait(&self, aid: Aid) -> Result<ExitStatus, String>`；`MockRuntimeClient::{exit(&self, aid: Aid, code: i32), set_state(&self, aid: Aid, state: AgentState)}`；字段 `infos: Mutex<BTreeMap<Aid, AgentInfo>>`、`log_texts: Mutex<BTreeMap<Aid, String>>`。Task 3–5、7 依赖这些。

- [ ] **Step 1: 写失败的测试**

`factory/core/src/runtime.rs` 末尾追加：

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn mock_info_is_unknown_until_exit_and_wait_blocks_until_then() {
        let rt = Arc::new(MockRuntimeClient::default());
        assert!(rt.info(1).is_err(), "没有记录的 aid 视为未知");

        let rt2 = rt.clone();
        let waiter = std::thread::spawn(move || rt2.wait(1));
        std::thread::sleep(Duration::from_millis(50));

        rt.set_state(1, AgentState::Suspended { deep: true });
        assert_eq!(rt.info(1).unwrap().state, AgentState::Suspended { deep: true });

        rt.exit(1, 3);
        let st = waiter.join().unwrap().expect("wait 应返回退出状态");
        assert_eq!(st.code, Some(3));
        assert_eq!(rt.info(1).unwrap().state, AgentState::Zombie);

        rt.log_texts.lock().unwrap().insert(1, "日志".into());
        assert_eq!(rt.logs(1, 40).unwrap(), "日志");
        assert!(rt.logs(2, 40).is_err());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factory-core --offline`
Expected: FAIL —— `wait` 不在 trait 里、`set_state` / `log_texts` 不存在。

- [ ] **Step 3: 实现**

`factory/core/src/runtime.rs`：把 `use abi::{AgentInfo, AgentSpec, Aid};` 与 `use std::sync::Mutex;` 改成：

```rust
use abi::{AgentInfo, AgentSpec, AgentState, Aid, ExitReason, ExitStatus};
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex};
```

trait 里在 `fn logs(...)` 之后加：

```rust
    /// 阻塞到 Agent 退出并返回退出状态。底座的僵尸记录只保留 10 秒且被一次 `wait` 回收，
    /// 调用方必须自己保存结果。
    fn wait(&self, aid: Aid) -> Result<ExitStatus, String>;
```

`LocalLibrongosClient` 里在 `logs` 之后加：

```rust
    fn wait(&self, aid: Aid) -> Result<ExitStatus, String> {
        librongos::wait(aid).map_err(|e| format!("{e:?}"))
    }
```

把 `MockRuntimeClient` 的定义与 `impl RuntimeClient` 整段替换为：

```rust
/// 内存 Mock 客户端（用于控制面单测与离线验收）
#[derive(Default)]
pub struct MockRuntimeClient {
    pub spawned: Mutex<Vec<AgentSpec>>,
    pub suspended: Mutex<Vec<(Aid, bool)>>,
    pub resumed: Mutex<Vec<Aid>>,
    pub killed_trees: Mutex<Vec<Aid>>,
    /// `info` 的返回表；`wait` 阻塞到表里出现该 aid 的 Zombie 条目
    pub infos: Mutex<BTreeMap<Aid, AgentInfo>>,
    /// `logs` 的返回表
    pub log_texts: Mutex<BTreeMap<Aid, String>>,
    exit_cv: Condvar,
}

impl MockRuntimeClient {
    fn entry(aid: Aid) -> AgentInfo {
        AgentInfo {
            aid,
            parent: 0,
            name: format!("mock-{aid}"),
            state: AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::new(),
        }
    }

    /// 标记 Agent 以给定退出码结束，并唤醒阻塞在 `wait` 上的线程。
    pub fn exit(&self, aid: Aid, code: i32) {
        let mut g = self.infos.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = AgentState::Zombie;
        info.exit = Some(ExitStatus { code: Some(code), signal: None, reason: ExitReason::Normal });
        g.insert(aid, info);
        self.exit_cv.notify_all();
    }

    /// 把 Agent 置为指定状态（不写退出状态）。
    pub fn set_state(&self, aid: Aid, state: AgentState) {
        let mut g = self.infos.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = state;
        g.insert(aid, info);
        self.exit_cv.notify_all();
    }
}

impl RuntimeClient for MockRuntimeClient {
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String> {
        let mut g = self.spawned.lock().unwrap();
        g.push(spec.clone());
        Ok(g.len() as Aid)
    }

    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String> {
        self.suspended.lock().unwrap().push((aid, deep));
        Ok(())
    }

    fn resume(&self, aid: Aid) -> Result<(), String> {
        self.resumed.lock().unwrap().push(aid);
        Ok(())
    }

    fn kill_tree(&self, aid: Aid) -> Result<(), String> {
        self.killed_trees.lock().unwrap().push(aid);
        Ok(())
    }

    fn info(&self, aid: Aid) -> Result<AgentInfo, String> {
        self.infos
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("mock info not found: {aid}"))
    }

    fn list(&self) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![])
    }

    fn logs(&self, aid: Aid, _tail_lines: usize) -> Result<String, String> {
        self.log_texts
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("mock logs not found: {aid}"))
    }

    fn wait(&self, aid: Aid) -> Result<ExitStatus, String> {
        let mut g = self.infos.lock().unwrap();
        loop {
            if let Some(info) = g.get(&aid) {
                if info.state == AgentState::Zombie {
                    if let Some(st) = info.exit {
                        return Ok(st);
                    }
                }
            }
            g = self.exit_cv.wait(g).unwrap();
        }
    }
}
```

`factory/daemon/tests/c2_control_plane_auth.rs` 的 `impl RuntimeClient for FakeRuntime` 里，在 `logs` 之后加：

```rust
    fn wait(&self, _aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        Err("n/a".into())
    }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`
Expected: PASS（`factoryd` 的 `a2` 旧测试仍通过：`MockRuntimeClient::info` 仍对未知 aid 返回 `Err`，而 Task 3 之前 `workflow_advance` 还不看退出状态）。

- [ ] **Step 5: 提交**

```bash
git add factory/core/src/runtime.rs factory/daemon/tests/c2_control_plane_auth.rs
git commit -m "feat(factory-core): add a blocking wait to the runtime client and extend the mock"
```

---

### Task 3: `factoryd` 采集退出状态，推进前检查

**Files:**
- Modify: `factory/daemon/src/lib.rs`

**Interfaces:**
- Consumes: Task 1 的 `AgentExit` / `last_exit` / `WorkflowRecordExit`；Task 2 的 `RuntimeClient::wait`、`MockRuntimeClient::{exit, set_state, infos, log_texts}`。
- Produces: `FactoryService.runtime: Arc<R>`（原为 `R`）；`pub fn attach_watcher(&mut self, svc: &Arc<Mutex<Self>>)`；私有 `watch_stage_agent` / `record_stage_exit` / `stage_outcome` / `advance_to_next`；`enum StageOutcome { Running, Suspended, Exited(AgentExit), Unknown }`；`fn exit_is_ok(&AgentExit) -> bool`；测试辅助 `wf_env` / `wf_create`。Task 4–8 依赖这些。

- [ ] **Step 1: 写失败的测试**

`factory/daemon/src/lib.rs` 的 `mod tests` 里，在 `fn sample_space` 之后加两个辅助函数：

```rust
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
```

并追加测试：

```rust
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
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline advance_requires_a_normal_stage_exit`
Expected: FAIL —— 状态未知时旧代码直接推进（返回 `Workflow` 而不是 `EAGAIN`）。

- [ ] **Step 3: 实现**

`factory/daemon/src/lib.rs` 的 import 区：

```rust
use abi::{AgentSpec, Aid, ExitStatus, MountSpec, Quota};
```

```rust
use factory_core::workflow::{
    next_stage, now_ms, primary_role_for_stage, AgentExit, ArtifactRef, StageEvent, WorkItem,
    WorkItemStatus, WorkflowStore,
};
```

```rust
use std::collections::{BTreeMap, BTreeSet};
```

```rust
use std::sync::{Arc, Mutex, Weak};
```

在 `fn default_true()` 之后加：

```rust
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
```

结构体字段：`pub runtime: R,` 改为 `pub runtime: Arc<R>,`；在最后一个字段 `pub worker_bundle_override: Option<String>,` 之后加：

```rust
    /// 指向服务自身的弱引用，供阶段退出等待线程回写退出状态
    watcher: Option<Weak<Mutex<FactoryService<R, E>>>>,
    /// 已挂退出等待线程的 aid
    watched: BTreeSet<Aid>,
```

两个 impl 块的泛型约束加上 `'static`：

```rust
impl<R: RuntimeClient + 'static> FactoryService<R, LocalToolExecutor> {
```

```rust
impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
```

`with_executor` 的 `Self { ... }` 里：`runtime,` 改为 `runtime: Arc::new(runtime),`，并在 `worker_bundle_override,` 之后加：

```rust
            watcher: None,
            watched: BTreeSet::new(),
```

在 `with_auth` 之后加四个方法：

```rust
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
            let result = runtime.wait(aid);
            let Some(svc) = weak.upgrade() else { return };
            let mut g = svc.lock().unwrap();
            match result {
                Ok(st) => g.record_stage_exit(&id, aid, st),
                Err(_) => {
                    g.watched.remove(&aid);
                }
            }
        });
    }

    /// 把退出状态记到工单并写 WAL。只认当前阶段的 aid；aid 对不上、状态已终结或已有记录时丢弃。
    fn record_stage_exit(&mut self, id: &str, aid: Aid, st: ExitStatus) {
        self.watched.remove(&aid);
        let Some(w) = self.workflows.get(id) else { return };
        let current = match w.status {
            WorkItemStatus::Running { aid: cur } | WorkItemStatus::AwaitingApproval { aid: cur, .. } => cur,
            _ => return,
        };
        if current != aid || w.last_exit.is_some_and(|e| e.aid == aid) {
            return;
        }
        let exit = AgentExit { aid, code: st.code, signal: st.signal, reason: st.reason };
        if let Some(item) = self.workflows.get_mut(id) {
            item.last_exit = Some(exit);
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordExit {
            id: id.to_string(),
            exit: Some(exit),
        }) {
            eprintln!("factoryd: 记录阶段 Agent aid={aid} 退出状态失败: {msg}");
        }
    }

    /// 当前阶段 Agent 的状态：优先读已记录的退出状态，其次问底座。
    fn stage_outcome(&mut self, id: &str, aid: Aid) -> StageOutcome {
        if let Some(ex) = self.workflows.get(id).and_then(|w| w.last_exit) {
            if ex.aid == aid {
                return StageOutcome::Exited(ex);
            }
        }
        match self.runtime.info(aid) {
            Ok(info) => match info.state {
                abi::AgentState::Zombie => match info.exit {
                    Some(st) => {
                        self.record_stage_exit(id, aid, st);
                        match self.workflows.get(id).and_then(|w| w.last_exit) {
                            Some(ex) if ex.aid == aid => StageOutcome::Exited(ex),
                            _ => StageOutcome::Unknown,
                        }
                    }
                    None => StageOutcome::Unknown,
                },
                abi::AgentState::Suspended { deep: true } => StageOutcome::Suspended,
                _ => {
                    self.watch_stage_agent(id, aid);
                    StageOutcome::Running
                }
            },
            Err(_) => StageOutcome::Unknown,
        }
    }
```

`workflow_create`：在 `let _ = self.persist_wal(&FactoryWalOp::WorkflowCreate(item.clone()));` 之后、`FactoryResponse::Workflow(item)` 之前加：

```rust
        self.watch_stage_agent(&id, aid);
```

把 `workflow_advance` 整个函数替换为下面两个函数（`advance_to_next` 是原来的下半段，提示还是旧的，Task 5 再换）：

```rust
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
        if let Some(art) = artifact {
            let _ = self.workflows.record_artifact(id, cur_stage, art.clone());
            let _ = self.persist_wal(&FactoryWalOp::WorkflowRecordArtifact {
                id: id.to_string(),
                stage: cur_stage,
                artifact: art,
            });
        }
        match self.stage_outcome(id, prev_aid) {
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
        self.advance_to_next(id, prev_aid)
    }

    /// 吊销上一阶段的工具授权并进入下一阶段；运维态之后收口为 Completed。
    fn advance_to_next(&mut self, id: &str, prev_aid: Aid) -> FactoryResponse {
        let (cur_stage, space_id, title, workspace, line) = match self.workflows.get(id) {
            Some(w) => (
                w.current_stage,
                w.space_id.clone(),
                w.title.clone(),
                w.workspace.clone(),
                w.line.clone(),
            ),
            None => return FactoryResponse::Err { code: abi::ESRCH, message: format!("工单不存在: {id}") },
        };
        self.proxy.revoke(prev_aid);

        match next_stage(cur_stage) {
            Some(next) => {
                let role = primary_role_for_stage(next);
                let prompt = format!("[{next:?}] 工单 {id}: {title}");
                let next_aid = match self.dispatch_task(
                    &space_id,
                    role,
                    &workspace,
                    &prompt,
                    None,
                    Some(line),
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
                let _ = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                    id: id.to_string(),
                    stage: next,
                    status,
                    event,
                });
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
                let _ = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                    id: id.to_string(),
                    stage: cur_stage,
                    status,
                    event,
                });
                FactoryResponse::Workflow(out)
            }
        }
    }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`
Expected: PASS —— 新测试通过。旧测试 `a2_five_stage_workflow_deep_gate_tool_proxy_and_assets_e2e` 此时**会失败**（它推进时没有标记 Agent 退出，得到 `EAGAIN`），Task 4 重写它；本步只确认新测试与除 `a2` 外的测试通过。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "feat(factoryd): capture stage agent exits with a wait thread and block advance until a normal exit"
```

---

### Task 4: 出口门禁与审批语义

**Files:**
- Modify: `factory/daemon/src/lib.rs`

**Interfaces:**
- Consumes: Task 3 的 `stage_outcome` / `StageOutcome` / `exit_is_ok` / `advance_to_next` / `wf_env` / `wf_create`。
- Produces: 推进遇到 `requires_approval` 阶段转入 `AwaitingApproval`（事件 `gate_reached`）；审批对在途挂起只 `resume`、对已正常退出才推进；挂起只对运行中的 Agent 有效。

- [ ] **Step 1: 写失败的测试**

把 `factory/daemon/src/lib.rs` 里旧的 `a2_five_stage_workflow_deep_gate_tool_proxy_and_assets_e2e` 整个测试替换为：

```rust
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
```

并追加两个测试：

```rust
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
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline`
Expected: FAIL —— 门禁阶段推进后直接进入下一阶段（没有 `AwaitingApproval`），审批仍会推进。

- [ ] **Step 3: 实现**

`workflow_advance` 里，把 `self.advance_to_next(id, prev_aid)`（函数末尾那一行）替换为：

```rust
        if profile_for(primary_role_for_stage(cur_stage)).requires_approval {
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
            let _ = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
                id: id.to_string(),
                stage: cur_stage,
                status,
                event,
            });
            return FactoryResponse::Workflow(out);
        }
        self.advance_to_next(id, prev_aid)
```

`workflow_pause_for_gate`：在取到 `(aid, stage)` 之后、`self.runtime.suspend(aid, true)` 之前插入：

```rust
        match self.stage_outcome(id, aid) {
            StageOutcome::Running => {}
            ref other => {
                return FactoryResponse::Err {
                    code: abi::EINVAL,
                    message: format!("在途挂起只对运行中的阶段 Agent 有效，aid={aid} 当前 {other:?}；已退出的阶段请用 WorkflowAdvance 进入出口门禁"),
                };
            }
        }
```

`workflow_approve_gate` 里，把从 `if let Err(msg) = self.runtime.resume(aid) {` 到函数结尾 `self.workflow_advance(id, None)` 的整段替换为：

```rust
        let resumed = match self.stage_outcome(id, aid) {
            StageOutcome::Suspended => {
                if let Err(msg) = self.runtime.resume(aid) {
                    return FactoryResponse::Err { code: abi::EINVAL, message: format!("DEEP 恢复失败: {msg}") };
                }
                true
            }
            StageOutcome::Exited(ex) if exit_is_ok(&ex) => false,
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
        let _ = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status: WorkItemStatus::Running { aid },
            event,
        });
        if resumed {
            return FactoryResponse::Workflow(self.workflows.get(id).unwrap().clone());
        }
        self.advance_to_next(id, aid)
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`
Expected: PASS（12 个 `factoryd` 单测：cred 2、auth 5、http 2、tests 9 里的 7 个 + 新增 3 个，共 12）。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "feat(factoryd): enforce exit gates and make approval resume in-flight agents without advancing"
```

---

### Task 5: 阶段重试与带上下文的阶段提示

**Files:**
- Modify: `factory/daemon/src/lib.rs`

**Interfaces:**
- Consumes: Task 3 的 `stage_outcome` / `watch_stage_agent` / `wf_env` / `wf_create`；Task 1 的 `WorkflowRecordExit { exit: None }`。
- Produces: `FactoryRequest::WorkflowRetryStage { id: String }`（权限同推进）；私有 `workflow_retry_stage(&mut self, id: &str) -> FactoryResponse` 与 `stage_prompt(&self, id: &str, stage: Stage, context: Option<(Aid, &str)>) -> String`。Task 6 的 `factoryctl` 依赖新请求变体。

- [ ] **Step 1: 写失败的测试**

`factory/daemon/src/lib.rs` 的 `mod tests` 里追加：

```rust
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
```

并在 `mod tests` 的辅助函数区（`wf_create` 之后）加：

```rust
    fn advance_wf2(svc: &mut FactoryService<MockRuntimeClient, MockExec>) -> FactoryResponse {
        svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::WorkflowAdvance {
                id: "wf-2".into(),
                artifact: Some(ArtifactRef { name: "需求规格".into(), path: "/w/spec.md".into(), kind: "markdown".into() }),
            },
        )
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline retry_redispatches`
Expected: FAIL —— `WorkflowRetryStage` 变体不存在。

- [ ] **Step 3: 实现**

`FactoryRequest` 里，在 `WorkflowRejectGate { ... },` 之后加：

```rust
    /// 重试当前阶段：终止旧 Agent，用同一阶段提示重新派发
    WorkflowRetryStage {
        id: String,
    },
```

`required_action` 里，把 `FactoryRequest::WorkflowAdvance { id, .. } | FactoryRequest::WorkflowPauseForGate { id, .. } =>` 改为：

```rust
        FactoryRequest::WorkflowAdvance { id, .. }
        | FactoryRequest::WorkflowPauseForGate { id, .. }
        | FactoryRequest::WorkflowRetryStage { id } => {
```

`dispatch_inner` 里，在 `WorkflowRejectGate` 分支之后加：

```rust
            FactoryRequest::WorkflowRetryStage { id } => self.workflow_retry_stage(&id),
```

`advance_to_next` 里，把 `let prompt = format!("[{next:?}] 工单 {id}: {title}");` 改为：

```rust
                let prompt = self.stage_prompt(id, next, Some((prev_aid, "上一阶段 Agent")));
```

（`title` 不再需要，从元组里去掉 `w.title.clone(),`。）

在 `workflow_advance` 之后加两个方法：

```rust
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
        match self.stage_outcome(id, old_aid) {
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
        self.proxy.revoke(old_aid);
        if let Some(item) = self.workflows.get_mut(id) {
            item.last_exit = None;
        }
        let _ = self.persist_wal(&FactoryWalOp::WorkflowRecordExit { id: id.to_string(), exit: None });

        let role = primary_role_for_stage(stage);
        let prompt = self.stage_prompt(id, stage, Some((old_aid, "上一次尝试")));
        let new_aid = match self.dispatch_task(&space_id, role, &workspace, &prompt, None, Some(line)) {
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
        let _ = self.persist_wal(&FactoryWalOp::WorkflowUpdateStatus {
            id: id.to_string(),
            stage,
            status,
            event,
        });
        self.watch_stage_agent(id, new_aid);
        FactoryResponse::Workflow(out)
    }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factory-core -p factoryd --offline`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "feat(factoryd): add stage retry and carry description, artifacts and prior log tail into stage prompts"
```

---

### Task 6: 入口接线（HTTP 409、`factoryctl`、main）

**Files:**
- Modify: `factory/daemon/src/http.rs`
- Modify: `factory/daemon/src/bin/factoryctl.rs`
- Modify: `factory/daemon/src/main.rs:88`

**Interfaces:**
- Consumes: Task 3 的 `attach_watcher`；Task 5 的 `FactoryRequest::WorkflowRetryStage`。
- Produces: `EAGAIN` → `409 Conflict`；`factoryctl workflow retry <id>`；factoryd 进程启动时挂上等待线程。

- [ ] **Step 1: 写失败的测试**

`factory/daemon/src/http.rs` 的 `mod tests` 里，把 `use super::{is_loopback, PORTAL_HTML};` 改为 `use super::{is_loopback, status_for_resp, PORTAL_HTML};`，并追加：

```rust
    #[test]
    fn busy_errors_map_to_conflict() {
        use crate::FactoryResponse;
        let err = |code| FactoryResponse::Err { code, message: "x".into() };
        assert_eq!(status_for_resp(&err(abi::EAGAIN)), "409 Conflict");
        assert_eq!(status_for_resp(&err(abi::EPERM)), "403 Forbidden");
        assert_eq!(status_for_resp(&err(abi::ESRCH)), "404 Not Found");
        assert_eq!(status_for_resp(&err(abi::EINVAL)), "400 Bad Request");
        assert_eq!(status_for_resp(&FactoryResponse::Ok), "200 OK");
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline busy_errors_map_to_conflict`
Expected: FAIL —— `EAGAIN` 映射到 `400 Bad Request`。

- [ ] **Step 3: 实现**

`factory/daemon/src/http.rs` 的 `status_for_resp`：在 `EPERM` 那行之后加：

```rust
        FactoryResponse::Err { code, .. } if *code == abi::EAGAIN => "409 Conflict",
```

`factory/daemon/src/bin/factoryctl.rs`：`usage()` 的字符串里 `factoryctl workflow approve <id>\n` 之后加 `  factoryctl workflow retry <id>\n`；`main` 的 match 里，在 `["workflow", "approve", id]` 之后加：

```rust
        ["workflow", "retry", id] => FactoryRequest::WorkflowRetryStage { id: (*id).to_string() },
```

`factory/daemon/src/main.rs`：`let svc = Arc::new(Mutex::new(svc));` 之后加：

```rust
    svc.lock().unwrap().attach_watcher(&svc);
```

- [ ] **Step 4: 运行测试与构建确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline && cargo build -p factoryd --offline`
Expected: PASS，四个 crate 的测试全绿，`factoryd` 与 `factoryctl` 构建成功。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/http.rs factory/daemon/src/bin/factoryctl.rs factory/daemon/src/main.rs
git commit -m "feat(factoryd): map busy errors to 409, add the retry command and attach the exit watcher at startup"
```

---

### Task 7: C3 集成回归（带等待线程）

**Files:**
- Create: `factory/daemon/tests/c3_gate_enforcement.rs`

**Interfaces:**
- Consumes: Task 1–6 的全部公开行为。
- Produces: 无（回归测试）。

- [ ] **Step 1: 写测试文件**

```rust
//! C3 回归：阶段 Agent 没有正常退出就推不动；门禁阶段没有审批就推不动。
//! 这里的 FakeRuntime 带阻塞 `wait`，服务经 `Arc<Mutex<..>>` 挂了等待线程，
//! 退出状态由等待线程写入工单与 WAL，而不是靠请求时的 `info` 兜底。

use factory_core::governance::ActorRole;
use factory_core::roles::Stage;
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::{ArtifactRef, WorkItem, WorkItemStatus};
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

type Svc = Arc<Mutex<FactoryService<FakeRuntime>>>;

#[derive(Default)]
struct FakeRuntime {
    agents: Mutex<BTreeMap<abi::Aid, abi::AgentInfo>>,
    cv: Condvar,
    spawned: Mutex<Vec<abi::AgentSpec>>,
    resumed: Mutex<Vec<abi::Aid>>,
    killed: Mutex<Vec<abi::Aid>>,
    logs: Mutex<BTreeMap<abi::Aid, String>>,
}

impl FakeRuntime {
    fn entry(aid: abi::Aid) -> abi::AgentInfo {
        abi::AgentInfo {
            aid,
            parent: 0,
            name: format!("fake-{aid}"),
            state: abi::AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::new(),
        }
    }

    /// 标记 Agent 以给定退出码结束，并唤醒等待线程。
    fn finish(&self, aid: abi::Aid, code: i32) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Zombie;
        info.exit = Some(abi::ExitStatus { code: Some(code), signal: None, reason: abi::ExitReason::Normal });
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn freeze(&self, aid: abi::Aid) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Suspended { deep: true };
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn thaw(&self, aid: abi::Aid) {
        let mut g = self.agents.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = abi::AgentState::Running;
        g.insert(aid, info);
        self.cv.notify_all();
    }

    fn put_logs(&self, aid: abi::Aid, text: &str) {
        self.logs.lock().unwrap().insert(aid, text.to_string());
    }

    fn spawned_len(&self) -> usize {
        self.spawned.lock().unwrap().len()
    }

    fn prompt_of(&self, idx: usize) -> String {
        self.spawned.lock().unwrap()[idx].args.last().cloned().unwrap()
    }
}

impl RuntimeClient for FakeRuntime {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        let mut s = self.spawned.lock().unwrap();
        s.push(spec.clone());
        let aid = s.len() as abi::Aid;
        self.agents.lock().unwrap().insert(aid, Self::entry(aid));
        Ok(aid)
    }

    fn suspend(&self, aid: abi::Aid, _deep: bool) -> Result<(), String> {
        self.freeze(aid);
        Ok(())
    }

    fn resume(&self, aid: abi::Aid) -> Result<(), String> {
        self.resumed.lock().unwrap().push(aid);
        self.thaw(aid);
        Ok(())
    }

    fn kill_tree(&self, aid: abi::Aid) -> Result<(), String> {
        self.killed.lock().unwrap().push(aid);
        self.finish(aid, 137);
        Ok(())
    }

    fn info(&self, aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        self.agents
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("无此 agent: {aid}"))
    }

    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(self.agents.lock().unwrap().values().cloned().collect())
    }

    fn logs(&self, aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        self.logs
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("无日志: {aid}"))
    }

    fn wait(&self, aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        let mut g = self.agents.lock().unwrap();
        loop {
            if let Some(info) = g.get(&aid) {
                if info.state == abi::AgentState::Zombie {
                    if let Some(st) = info.exit {
                        return Ok(st);
                    }
                }
            }
            g = self.cv.wait(g).unwrap();
        }
    }
}

fn actors() -> ActorDirectory {
    ActorDirectory::from_entries(vec![
        (1001, "dev-bob".into(), ActorRole::Developer),
        (1002, "arch-alice".into(), ActorRole::Architect),
        (1003, "ops-olive".into(), ActorRole::OpsEngineer),
    ])
    .unwrap()
}

fn new_service(dir: &Path) -> FactoryService<FakeRuntime> {
    FactoryService::new(
        FakeRuntime::default(),
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-c3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("workspaces").join("wf")).unwrap();
    dir
}

fn boot(dir: &Path) -> Svc {
    let mut svc = new_service(dir);
    svc.actors = actors();
    let svc = Arc::new(Mutex::new(svc));
    svc.lock().unwrap().attach_watcher(&svc);
    svc
}

fn space(id: &str) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: SpaceKind::Department,
        quota: abi::Quota { tokens: 200_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn call(svc: &Svc, uid: u32, req: FactoryRequest) -> FactoryResponse {
    svc.lock().unwrap().handle_uds(UdsCaller { uid, gid: uid, pid: None }, req)
}

fn create_req(id: &str, title: &str, description: &str, ws: &Path, line: Option<&str>) -> FactoryRequest {
    FactoryRequest::WorkflowCreate {
        id: id.into(),
        space_id: "dept-1".into(),
        title: title.into(),
        description: description.into(),
        workspace: ws.to_string_lossy().into_owned(),
        line: line.map(str::to_string),
    }
}

fn advance(id: &str) -> FactoryRequest {
    FactoryRequest::WorkflowAdvance { id: id.into(), artifact: None }
}

fn approve(id: &str) -> FactoryRequest {
    FactoryRequest::WorkflowApproveGate { id: id.into() }
}

fn workflow(resp: FactoryResponse) -> WorkItem {
    match resp {
        FactoryResponse::Workflow(item) => item,
        other => panic!("预期 Workflow，得到 {other:?}"),
    }
}

fn running_aid(resp: FactoryResponse) -> abi::Aid {
    match workflow(resp).status {
        WorkItemStatus::Running { aid } => aid,
        other => panic!("预期 Running，得到 {other:?}"),
    }
}

fn finish(svc: &Svc, aid: abi::Aid, code: i32) {
    svc.lock().unwrap().runtime.finish(aid, code);
}

/// 等等待线程把退出状态写进工单（最多 2 秒）。
fn wait_exit(svc: &Svc, id: &str, aid: abi::Aid) {
    for _ in 0..40 {
        let recorded = svc
            .lock()
            .unwrap()
            .workflows
            .get(id)
            .and_then(|w| w.last_exit)
            .is_some_and(|e| e.aid == aid);
        if recorded {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("阶段 Agent aid={aid} 的退出状态没有被等待线程记录");
}

fn err_code(resp: &FactoryResponse) -> u16 {
    match resp {
        FactoryResponse::Err { code, .. } => *code,
        other => panic!("预期 Err，得到 {other:?}"),
    }
}

#[test]
fn running_stage_cannot_advance_until_the_watcher_records_a_normal_exit() {
    let dir = tmp("running");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    let blocked = call(&svc, 0, advance("wf-1"));
    assert_eq!(err_code(&blocked), abi::EAGAIN, "{blocked:?}");
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 1, "被拒的推进不得派发新 Agent");

    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::ArchDesign);
    assert_eq!(item.status, WorkItemStatus::Running { aid: 2 });

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn non_gate_stage_prompt_carries_description_artifacts_and_previous_log_tail() {
    let dir = tmp("prompt");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(
        &svc,
        0,
        create_req("wf-1", "开发嵌入式心跳模块", "含 4A 评审与自动化测试", &ws, Some("embedded")),
    ));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    svc.lock().unwrap().runtime.put_logs(aid1, "第一阶段日志\n需求已澄清");

    let item = workflow(call(
        &svc,
        0,
        FactoryRequest::WorkflowAdvance {
            id: "wf-1".into(),
            artifact: Some(ArtifactRef { name: "需求规格".into(), path: "/w/spec.md".into(), kind: "markdown".into() }),
        },
    ));
    assert_eq!(item.current_stage, Stage::ArchDesign);

    let prompt = svc.lock().unwrap().runtime.prompt_of(1);
    for expected in [
        "[ArchDesign] 工单 wf-1: 开发嵌入式心跳模块",
        "需求描述：含 4A 评审与自动化测试",
        "产线：embedded",
        "- pm: 需求规格（markdown）/w/spec.md",
        "上一阶段 Agent（aid=1）输出尾部：\n第一阶段日志\n需求已澄清",
    ] {
        assert!(prompt.contains(expected), "提示缺少 {expected:?}:\n{prompt}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn design_gate_needs_an_architect_and_ops_gate_needs_an_ops_engineer() {
    let dir = tmp("gates");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let aid2 = running_aid(call(&svc, 0, advance("wf-1")));

    // 架构设计态正常退出 -> 出口门禁
    finish(&svc, aid2, 0);
    wait_exit(&svc, "wf-1", aid2);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(
        matches!(gated.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2),
        "{:?}",
        gated.status
    );
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 2, "门禁不得派发新 Agent");
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EINVAL, "待审时推进必须被拒");
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM, "Developer 不得审批设计门禁");

    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::DevBuild);
    let aid3 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };

    // 开发构建态、质量验证态：正常退出即推进
    finish(&svc, aid3, 0);
    wait_exit(&svc, "wf-1", aid3);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::QualityVerify);
    let aid4 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };
    finish(&svc, aid4, 0);
    wait_exit(&svc, "wf-1", aid4);
    let item = workflow(call(&svc, 0, advance("wf-1")));
    assert_eq!(item.current_stage, Stage::OpsMaintain);
    let aid5 = match item.status {
        WorkItemStatus::Running { aid } => aid,
        ref other => panic!("预期 Running，得到 {other:?}"),
    };

    // 运维门禁
    finish(&svc, aid5, 0);
    wait_exit(&svc, "wf-1", aid5);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { .. }), "{:?}", gated.status);
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM);
    assert_eq!(err_code(&call(&svc, 1002, approve("wf-1"))), abi::EPERM, "Architect 不得审批运维门禁");
    let done = workflow(call(&svc, 1003, approve("wf-1")));
    assert_eq!(done.status, WorkItemStatus::Completed);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn abnormal_exit_blocks_advance_and_retry_redispatches_the_same_stage() {
    let dir = tmp("retry");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 3);
    wait_exit(&svc, "wf-1", aid1);
    let bad = call(&svc, 0, advance("wf-1"));
    assert_eq!(err_code(&bad), abi::EINVAL, "{bad:?}");

    let item = workflow(call(&svc, 0, FactoryRequest::WorkflowRetryStage { id: "wf-1".into() }));
    assert_eq!(item.current_stage, Stage::ProjectMgmt);
    assert_eq!(item.status, WorkItemStatus::Running { aid: 2 });
    assert_eq!(item.last_exit, None, "重试必须清掉旧的退出记录");
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EAGAIN, "新 Agent 仍在运行时不得推进");

    // 新 Agent 运行中再次重试：旧 Agent 被终止，重试提示带上一次尝试的日志
    svc.lock().unwrap().runtime.put_logs(2, "第二次尝试失败");
    let item = workflow(call(&svc, 0, FactoryRequest::WorkflowRetryStage { id: "wf-1".into() }));
    assert_eq!(item.status, WorkItemStatus::Running { aid: 3 });
    assert_eq!(*svc.lock().unwrap().runtime.killed.lock().unwrap(), vec![2]);
    let prompt = svc.lock().unwrap().runtime.prompt_of(2);
    assert!(prompt.contains("上一次尝试（aid=2）输出尾部：\n第二次尝试失败"), "{prompt}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn in_flight_pause_approval_only_resumes_and_exit_gate_follows() {
    let dir = tmp("inflight");
    let svc = boot(&dir);
    let ws = dir.join("workspaces").join("wf");
    assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
    finish(&svc, aid1, 0);
    wait_exit(&svc, "wf-1", aid1);
    let aid2 = running_aid(call(&svc, 0, advance("wf-1")));

    let paused = workflow(call(
        &svc,
        0,
        FactoryRequest::WorkflowPauseForGate { id: "wf-1".into(), gate_reason: "等待 4A 架构师评审".into() },
    ));
    assert!(matches!(paused.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2));
    // 工单已待审：推进被拒（EINVAL，先审批）。Agent 挂起但工单仍为 Running 时才是 EAGAIN。
    assert_eq!(err_code(&call(&svc, 0, advance("wf-1"))), abi::EINVAL, "待审期间不得推进");
    assert_eq!(err_code(&call(&svc, 1001, approve("wf-1"))), abi::EPERM);

    // 审批只恢复：不推进、不派发新 Agent
    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::ArchDesign);
    assert_eq!(item.status, WorkItemStatus::Running { aid: aid2 });
    assert_eq!(svc.lock().unwrap().runtime.spawned_len(), 2);
    assert_eq!(*svc.lock().unwrap().runtime.resumed.lock().unwrap(), vec![aid2]);

    // 恢复后的 Agent 正常退出 -> 再次推进才进入出口门禁
    finish(&svc, aid2, 0);
    wait_exit(&svc, "wf-1", aid2);
    let gated = workflow(call(&svc, 0, advance("wf-1")));
    assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2));
    let item = workflow(call(&svc, 1002, approve("wf-1")));
    assert_eq!(item.current_stage, Stage::DevBuild);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_restores_gate_state_and_exit_record() {
    let dir = tmp("restart");
    let ws = dir.join("workspaces").join("wf");
    {
        let svc = boot(&dir);
        assert!(matches!(call(&svc, 0, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
        let aid1 = running_aid(call(&svc, 0, create_req("wf-1", "t", "d", &ws, None)));
        finish(&svc, aid1, 0);
        wait_exit(&svc, "wf-1", aid1);
        let aid2 = running_aid(call(&svc, 0, advance("wf-1")));
        finish(&svc, aid2, 0);
        wait_exit(&svc, "wf-1", aid2);
        let gated = workflow(call(&svc, 0, advance("wf-1")));
        assert!(matches!(gated.status, WorkItemStatus::AwaitingApproval { .. }));
    }

    // 重启后的新实例不挂等待线程：门禁状态与退出记录都来自 WAL
    let mut svc = new_service(&dir);
    svc.actors = actors();
    let item = svc.workflows.get("wf-1").unwrap().clone();
    assert!(matches!(item.status, WorkItemStatus::AwaitingApproval { aid: 2, .. }), "{:?}", item.status);
    assert_eq!(item.last_exit.map(|e| (e.aid, e.code)), Some((2, Some(0))));

    let resp = svc.handle_uds(
        UdsCaller { uid: 1002, gid: 1002, pid: None },
        approve("wf-1"),
    );
    assert_eq!(workflow(resp).current_stage, Stage::DevBuild);

    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: 运行测试**

Run: `cargo test -p factoryd --offline --test c3_gate_enforcement`
Expected: 6 个测试全部 PASS。若失败，按失败信息修实现（不要改测试的断言意图）。

- [ ] **Step 3: 提交**

```bash
git add factory/daemon/tests/c3_gate_enforcement.rs
git commit -m "test(factoryd): add C3 gate enforcement regression with the exit watcher thread"
```

---

### Task 8: 改写 `p2_workflow_deep_gate` 到新流程（容器内验证）

**Files:**
- Modify: `agentd/tests/p2_workflow_deep_gate.rs`

**Interfaces:**
- Consumes: Task 1–6 的全部行为；真实 agentd 的 `librongos::{info, logs}`。
- Produces: 无（真实环境回归）。

说明：等待线程会调用 `librongos::wait` 并回收底座的僵尸记录，测试**不得**再自己 `librongos::wait` 阶段 Agent（会与等待线程争抢），改为轮询工单的 `last_exit`。

- [ ] **Step 1: 改写测试**

把文件头注释改成：

```rust
//! P2 收口集成测试（零 Mock，C3 后）：
//! 真实 agentd + 真实 gateway + 真实 factoryd (LocalLibrongosClient) + 真实 agents/worker 二进制：
//! 1. WorkflowCreate 启动 ProjectMgmt (AiReq, aid=1) -> 正常退出 -> factoryd 等待线程记录退出状态
//! 2. WorkflowAdvance 推进至 ArchDesign (AiDesign, aid=2) -> 在途调用 WorkflowPauseForGate
//!    -> 触发真实 SIGUSR1 DEEP 挂起 -> 验证 agentd 状态变为 SUSPENDED deep=1 且 pid=None（进程已释放）
//! 3. 挂起期间推进被拒（EAGAIN）；Developer 尝试审批设计门禁 -> 强制 RBAC 拒绝 EPERM
//! 4. Architect 审批 -> 触发真实 librongos::resume(aid=2) 跨进程 checkpoint 续跑，只恢复不推进
//! 5. aid=2 正常退出后再次推进 -> 出口门禁 AwaitingApproval -> Architect 审批 -> DevBuild (aid=3)
//! 6. 逐阶段正常退出后推进：QualityVerify (aid=4) -> OpsMaintain (aid=5) -> 运维门禁 -> OpsEngineer 审批 -> Completed
//! 7. 校验全部 5 个阶段真实 worker 均成功运行、gateway 按空间精确归集全部 5 态 Token
```

import 区把 `use std::sync::Arc;` 改为 `use std::sync::{Arc, Mutex};`。

`svc.actors` 的映射表加一行 `(1003, "ops-olive".into(), ActorRole::OpsEngineer),`。

在 `assert!(matches!(svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space { ... })), FactoryResponse::Ok));` 之后，把从 `// Stage 1` 到 `let _ = std::fs::remove_dir_all(&dir);` 之前的整段替换为：

```rust
    // 挂上退出等待线程；之后所有请求经共享服务进入
    let svc = Arc::new(Mutex::new(svc));
    svc.lock().unwrap().attach_watcher(&svc);
    let root = UdsCaller::root(None);
    let call = |caller: UdsCaller, req: FactoryRequest| svc.lock().unwrap().handle_uds(caller, req);
    let advance = |id: &str| call(root, FactoryRequest::WorkflowAdvance { id: id.to_string(), artifact: None });
    let approve = |caller: UdsCaller, id: &str| call(caller, FactoryRequest::WorkflowApproveGate { id: id.to_string() });
    let wait_exit = |id: &str, aid: abi::Aid| {
        for _ in 0..400 {
            let recorded = svc
                .lock()
                .unwrap()
                .workflows
                .get(id)
                .and_then(|w| w.last_exit)
                .is_some_and(|e| e.aid == aid);
            if recorded {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("阶段 Agent aid={aid} 的退出状态在 20 秒内没有被 factoryd 记录");
    };
    let exit_code = |id: &str, aid: abi::Aid| {
        svc.lock()
            .unwrap()
            .workflows
            .get(id)
            .and_then(|w| w.last_exit)
            .filter(|e| e.aid == aid)
            .and_then(|e| e.code)
    };

    // Stage 1: ProjectMgmt (AiReq, aid=1)
    let aid1 = match call(
        root,
        FactoryRequest::WorkflowCreate {
            id: "wf-real-1".into(),
            space_id: "dept-wf".into(),
            title: "五态全真闭环".into(),
            description: "验证 DEEP 挂起与五态交接".into(),
            workspace: ws.to_string_lossy().into_owned(),
            line: Some("main".into()),
        },
    ) {
        FactoryResponse::Workflow(item) => match item.status {
            WorkItemStatus::Running { aid } => aid,
            other => panic!("预期 Running: {other:?}"),
        },
        other => panic!("WorkflowCreate 失败: {other:?}"),
    };
    wait_exit("wf-real-1", aid1);
    assert_eq!(exit_code("wf-real-1", aid1), Some(0), "aid1 应正常退出");

    // Stage 2: ArchDesign (AiDesign, aid=2) -> 在途触发真实 DEEP 深度挂起
    let aid2 = match advance("wf-real-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::ArchDesign);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Advance 到 ArchDesign 失败: {other:?}"),
    };
    // 等待 aid2 进入慢速流式推理（call_count >= 2）
    for _ in 0..50 {
        if call_count.load(Ordering::SeqCst) >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        call(
            root,
            FactoryRequest::WorkflowPauseForGate {
                id: "wf-real-1".into(),
                gate_reason: "等待 4A 架构师评审".into(),
            },
        ),
        FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { .. })
    ));

    // 等待真实 agentd 将 aid2 转为 SUSPENDED deep=1 且 pid=None（进程已彻底退出释放算力）
    let mut deeply_suspended = false;
    for _ in 0..80 {
        if let Ok(info) = librongos::info(aid2) {
            if info.state == (abi::AgentState::Suspended { deep: true }) && info.pid.is_none() {
                deeply_suspended = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(deeply_suspended, "aid={aid2} 应真实进入 SUSPENDED deep=1 且释放进程");

    // 挂起期间推进被拒
    let blocked = advance("wf-real-1");
    assert!(matches!(blocked, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{blocked:?}");

    // Developer 越权审批设计门禁 -> 强制 RBAC 拒绝 EPERM
    let dev = UdsCaller { uid: 1001, gid: 1001, pid: None };
    let arch = UdsCaller { uid: 1002, gid: 1002, pid: None };
    let ops = UdsCaller { uid: 1003, gid: 1003, pid: None };
    let dev_try = approve(dev, "wf-real-1");
    assert!(matches!(dev_try, FactoryResponse::Err { code, .. } if code == abi::EPERM));

    // Architect 审批：只恢复，不推进
    let resumed = approve(arch, "wf-real-1");
    assert!(
        matches!(resumed, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::Running { aid } if aid == aid2)),
        "{resumed:?}"
    );
    wait_exit("wf-real-1", aid2);
    assert_eq!(exit_code("wf-real-1", aid2), Some(0), "aid2 应从 checkpoint 续跑后正常退出");
    let aid2_logs = librongos::logs(aid2, 100).unwrap_or_default();
    assert!(
        aid2_logs.contains("resumed from checkpoint"),
        "aid2 应经真实 checkpoint 续跑，日志:\n{aid2_logs}"
    );

    // 出口门禁：再次推进 -> 待审 -> Architect 审批 -> Stage 3 DevBuild (aid=3)
    let gated = advance("wf-real-1");
    assert!(
        matches!(gated, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2)),
        "{gated:?}"
    );
    let aid3 = match approve(arch, "wf-real-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::DevBuild);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Architect 审批失败: {other:?}"),
    };
    wait_exit("wf-real-1", aid3);
    assert_eq!(exit_code("wf-real-1", aid3), Some(0));

    // Stage 4: QualityVerify (aid=4)
    let aid4 = match advance("wf-real-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::QualityVerify);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Stage 4 失败: {other:?}"),
    };
    wait_exit("wf-real-1", aid4);
    assert_eq!(exit_code("wf-real-1", aid4), Some(0));

    // Stage 5: OpsMaintain (aid=5) -> 运维门禁 -> OpsEngineer 审批 -> Completed
    let aid5 = match advance("wf-real-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::OpsMaintain);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Stage 5 失败: {other:?}"),
    };
    wait_exit("wf-real-1", aid5);
    assert_eq!(exit_code("wf-real-1", aid5), Some(0));

    let ops_gated = advance("wf-real-1");
    assert!(
        matches!(ops_gated, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid5)),
        "{ops_gated:?}"
    );
    let arch_try = approve(arch, "wf-real-1");
    assert!(matches!(arch_try, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{arch_try:?}");
    let done = approve(ops, "wf-real-1");
    assert!(matches!(done, FactoryResponse::Workflow(ref item) if item.status == WorkItemStatus::Completed), "{done:?}");

    // 校验 gateway 账本精准归集全部 5 态真实 Token（5 次成功完成 * 20 tokens = 100）
    let snap = svc.lock().unwrap().efficiency_snapshot();
    assert_eq!(snap.completed_workflows, 1);
    assert!(
        snap.tokens_by_space.get("dept-wf").copied().unwrap_or(0) >= 100,
        "dept-wf 应归集全部 5 态真实 Token: {:?}",
        snap.tokens_by_space
    );
```

- [ ] **Step 2: 容器内验证**

Run: `make test-cargo`
Expected: 退出码 0。若 `p2_workflow_deep_gate` 失败，按失败信息修实现或测试时序（例如轮询窗口），不要放宽断言。

- [ ] **Step 3: 提交**

```bash
git add agentd/tests/p2_workflow_deep_gate.rs
git commit -m "test(agentd): run the real five-stage workflow through exit gates and in-flight resume"
```

---

### Task 9: 全量回归与审计报告

**Files:**
- Modify: `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`（C3 小节）
- Create: `docs/superpowers/audits/evidence/c3-make-test-cargo-2026-12-17.log`

**Interfaces:**
- Consumes: Task 1–8 的全部结果。
- Produces: 无（交付记录）。

- [ ] **Step 1: 本机全量**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过。记录通过数。

- [ ] **Step 2: 容器全量并留档**

Run: `make test-cargo 2>&1 | tee docs/superpowers/audits/evidence/c3-make-test-cargo-2026-12-17.log; echo "exit=${pipestatus[1]}"`
Expected: 退出码 0。失败时保留失败日志为 `c3-make-test-cargo-2026-12-17-runN-<原因>.log`，修完重跑。

- [ ] **Step 3: 审计报告 C3 小节加“修复状态”**

在 C3 小节标题下、原描述之后加一个 `**修复状态（2026-12-17，分支 fix/c3-approval-gate-enforcement，未合并、未推送）**` 块，含五项，数字只写实际跑出来的：

- 已修：`workflow_advance` 现在要求阶段 Agent 正常退出；门禁阶段（架构设计态、运行维护态）正常退出后转入待审；审批对在途挂起只 `resume`；新增 `WorkflowRetryStage`；阶段提示含描述、产物与上一阶段日志尾部；退出状态由等待线程写入 WAL。
- 验证：本机 N 个测试通过；容器 `make test-cargo` N 通过 0 失败 N 忽略（证据 `evidence/c3-make-test-cargo-2026-12-17.log`）。
- 说明：底座 agentd 只保留 10 秒僵尸记录且 `wait` 一次即回收，所以 factoryd 自己起等待线程保存退出状态。
- 仍未解决：规格第 9 节的残余风险（factoryd 停机期间退出的 Agent 只能重试或驳回；每个在跑工单多一个阻塞线程；门禁不校验产物内容；日志尾部跨阶段提示注入；异常退出后工单仍显示 Running；推进仍由人或外部调度触发）。
- 行为变化：未正常退出或未审批时 `WorkflowAdvance` 返回 `EAGAIN`（HTTP 409）/ `EINVAL`；审批不再自动推进；`p2_workflow_deep_gate` 改为轮询工单的退出记录。

- [ ] **Step 4: 提交**

```bash
git add docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md docs/superpowers/audits/evidence/
git commit -m "docs: record the C3 fix status and container regression log"
```

---

## 任务依赖

Task 1 → Task 2 → Task 3 → Task 4 → Task 5 → Task 6 → Task 7 → Task 8 → Task 9。Task 7 与 Task 8 都依赖 Task 6，可以互换顺序。
