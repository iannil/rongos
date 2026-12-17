# rongos 审批门禁由流程强制设计（C3）

> 日期：2026-12-17  
> 分支：`fix/c3-approval-gate-enforcement`（基线 `fix/c2-control-plane-auth` `fa3b7aa`）  
> 关联：[应用层生产就绪审计](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) C3 · [C2 控制面认证设计](2026-12-17-rongos-control-plane-auth-design.md)  
> 状态：设计已确认，待实现

---

## 1. 问题

五态工作流的流转不受流程约束：

- `workflow_advance` 只要求工单是 `Running`。它不查当前阶段 Agent 是否结束，不查阶段是否需要审批，直接派发下一阶段；`RoleProfile.requires_approval` 在生产代码中从未被读取。
- `workflow_approve_gate` 先 `resume` 被挂起的 Agent，随后立刻推进到下一阶段。被恢复的 Agent 随即被吊销工具授权。
- 阶段提示只有工单 ID 与标题，不含描述、产物与前序上下文。

后果：Developer 角色可以把工单一路推进到 `Completed`，不经过任何门禁，也不要求 Agent 做过任何事。

约束：底座 agentd 只在 Agent 退出后保留 10 秒僵尸记录（`ZOMBIE_GRACE`），超时或被 `wait` 一次就回收，退出状态不落盘。factoryd 必须在 Agent 退出时自己观察并记录退出状态。

## 2. 目标与非目标

**目标**

- 阶段 Agent 没有正常退出，工单就推不动。
- 门禁阶段（`requires_approval`）没有人工审批，工单就推不动；Admin 也不例外。
- 审批通过时，Agent 已正常退出才推进，仍在挂起中就只恢复。
- 阶段失败后有出路：可以重试当前阶段，也可以驳回。
- 阶段提示带上需求描述、已登记产物与上一阶段 Agent 的输出尾部。

**非目标**

- 自动推进：Agent 退出后工单不自动进入下一阶段，仍由人或外部调度触发 `WorkflowAdvance`。
- 自动化质量门禁（安全扫描、覆盖率、4A 预审等产物内容校验）。
- 新增 `Failed` 工单状态。
- 改动底座 agentd。
- C4（组装脚本注入）、H1–H3 的其余项。

## 3. 状态机

状态枚举不变：`Pending`、`Running { aid }`、`AwaitingApproval { aid, gate_reason }`、`Completed`、`Rejected { reason }`。

`WorkItem` 新增字段 `last_exit: Option<AgentExit>`，记录当前阶段 Agent 的退出状态；它绑定 aid，aid 对不上当前阶段时视为没有记录。

| 当前 | 请求 | 条件 | 结果 |
|---|---|---|---|
| Running | Advance | Agent 仍在运行 | 拒绝（EAGAIN），不变 |
| Running | Advance | Agent 挂起中 | 拒绝（EAGAIN），不变 |
| Running | Advance | 退出状态未知 | 拒绝（EAGAIN），提示重试或驳回 |
| Running | Advance | Agent 异常退出 | 拒绝（EINVAL），写明退出码、信号、原因 |
| Running | Advance | 正常退出，非门禁阶段 | 推进到下一阶段；运维态之后为 `Completed` |
| Running | Advance | 正常退出，门禁阶段 | 转入 `AwaitingApproval`（出口门禁） |
| Running | PauseForGate | Agent 仍在运行 | DEEP 挂起，转入 `AwaitingApproval`（在途） |
| Running | RetryStage | 任意 | 终止旧 Agent，重新派发当前阶段，`Running { 新 aid }` |
| Running | Reject | 任意 | `kill_tree`，转入 `Rejected`（不变） |
| AwaitingApproval | Advance | — | 拒绝（EINVAL），先审批 |
| AwaitingApproval | Approve | Agent 已正常退出（出口门禁） | 推进 |
| AwaitingApproval | Approve | Agent 挂起中（在途） | 只 `resume`，回到 `Running` |
| AwaitingApproval | Approve | 异常退出或状态未知 | 拒绝，不变 |
| AwaitingApproval | RetryStage | — | 拒绝（EINVAL） |
| AwaitingApproval | Reject | — | `kill_tree`，转入 `Rejected`（不变） |

正常退出定义为 `code == Some(0)` 且 `signal == None`。

## 4. 组件

### 4.1 `factory/core/src/workflow.rs`：退出记录

```rust
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentExit {
    pub aid: Aid,
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: ExitReason,
}
```

`WorkItem` 加 `#[serde(default)] pub last_exit: Option<AgentExit>`。

### 4.2 `factory/core/src/wal.rs`：退出记录落盘

新增 op：

```rust
WorkflowRecordExit { id: String, exit: Option<AgentExit> }
```

apply 时 `w.last_exit = exit.clone()`；`None` 用于重试时清除旧记录。

### 4.3 `factory/core/src/runtime.rs`：阻塞等待

```rust
fn wait(&self, aid: Aid) -> Result<ExitStatus, String>;   // 阻塞到 Agent 退出
```

- `LocalLibrongosClient`：`librongos::wait(aid).map_err(|e| format!("{e:?}"))`。
- `MockRuntimeClient`：新增 `infos: Mutex<BTreeMap<Aid, AgentInfo>>` 与 `exit_cv: Condvar`。`info` 从表里取，取不到返回 `Err`（与现状一致）。`wait` 阻塞到表里该 aid 出现 `Zombie` 条目，返回其 `exit`。新增辅助方法 `exit(aid, code)`，写入 `Zombie` 条目并唤醒等待者。

### 4.4 `factory/daemon/src/lib.rs`：流程强制

**字段**

- `runtime: Arc<R>`（原来是 `R`），供等待线程持有。
- `watcher: Option<Weak<Mutex<FactoryService<R, E>>>>`，由 `attach_watcher(&mut self, svc: &Arc<Mutex<Self>>)` 设置。main.rs 与集成测试在构造 `Arc<Mutex<FactoryService>>` 后调用一次。不经过 `Arc` 的单元测试没有等待线程，走 `info` 兜底。
- `watched: BTreeSet<Aid>`，防止对同一 aid 重复挂等待线程。

**退出状态的采集**

```rust
fn watch_stage_agent(&mut self, id: &str, aid: Aid)   // 起线程调 runtime.wait，回写后调用 record_stage_exit
fn record_stage_exit(&mut self, id: &str, aid: Aid, st: ExitStatus)
fn stage_outcome(&mut self, id: &str, aid: Aid) -> StageOutcome
```

- `watch_stage_agent`：没有 `watcher` 就直接返回；`watched` 里已有该 aid 也直接返回。线程体：`runtime.wait(aid)` 返回 `Err` 时结束；成功时升级弱引用、短暂持锁、调用 `record_stage_exit`。
- `record_stage_exit`：从 `watched` 移除 aid；工单不存在、当前状态不是 `Running` / `AwaitingApproval`、当前 aid 不是该 aid 时丢弃。否则写 `last_exit` 并追加 `WorkflowRecordExit`；写 WAL 失败时打印到 stderr，内存状态保留。
- `stage_outcome`：
  1. `last_exit` 存在且 aid 吻合 → `Exited`。
  2. 否则 `runtime.info(aid)`：
     - `Zombie` 且有 `exit` → 调 `record_stage_exit` 后返回 `Exited`。
     - `Suspended { deep: true }` → `Suspended`。
     - 其他状态 → 补挂等待线程，返回 `Running`。
  3. `info` 报错 → `Unknown`。

**入口**

- `workflow_create`：创建工单后 `watch_stage_agent(id, aid)`。
- `workflow_advance(id, artifact)`：
  1. 状态必须是 `Running`，否则 EINVAL（待审时提示先审批）。
  2. 有 `artifact` 先记入当前阶段。
  3. 按 `stage_outcome` 判定：运行中、挂起中、未知 → EAGAIN；异常退出 → EINVAL；正常退出才继续。
  4. `profile_for(primary_role_for_stage(stage)).requires_approval` 为真 → 转入 `AwaitingApproval`，`gate_reason` 写明阶段与门禁名，记 `gate_reached` 事件，返回 `Workflow(item)`。
  5. 否则 `advance_to_next`。
- `advance_to_next(id, prev_aid)`：现有的推进逻辑——吊销上一阶段工具授权；`next_stage` 为 `Some` 时用 `stage_prompt` 派发下一阶段并挂等待线程，为 `None` 时置 `Completed`。
- `workflow_approve_gate(id, approver)`：状态必须是 `AwaitingApproval`。
  - `Suspended` → `resume`，状态回到 `Running`，记 `gate_approved` 事件（写明“在途挂起，已恢复”），返回。
  - `Exited` 且正常 → 记 `gate_approved` 事件，状态置 `Running { aid }`，然后 `advance_to_next`。
  - 其他 → 拒绝，不变。
- `workflow_pause_for_gate(id, gate_reason)`：`stage_outcome` 必须是 `Running`；已退出或未知时返回 EINVAL，提示用 `WorkflowAdvance` 进入出口门禁。
- `workflow_retry_stage(id)`（新）：状态必须是 `Running`。
  1. `stage_outcome` 为 `Running` 或 `Suspended` 时 `kill_tree(aid)`，失败返回 EAGAIN；`Exited` 或 `Unknown` 时跳过。
  2. 吊销工具授权，清 `last_exit`（写 `WorkflowRecordExit { exit: None }`）。
  3. 用 `stage_prompt`（上下文取旧 aid 的日志）重新派发当前阶段，状态置 `Running { 新 aid }`，记 `retry` 事件，挂等待线程。

**请求与权限**

- 新增 `FactoryRequest::WorkflowRetryStage { id: String }`，`required_action` 映射到 `Action::WorkflowAdvance`，target `workflow:{id}`。

### 4.5 `factory/daemon/src/http.rs`

`status_for_resp` 增加 `EAGAIN → 409 Conflict`。

### 4.6 `factoryctl`

新增 `factoryctl workflow retry <id>`，用法说明加一行。

## 5. 阶段提示

```text
[{stage:?}] 工单 {id}: {title}
需求描述：{description}
产线：{line}
已登记产物：
- {阶段标签}: {名称}（{类型}）{路径}
{上下文标签}（aid={N}）输出尾部：
{日志最后 40 行，最多 4000 字符}
```

- 推进时上下文标签为“上一阶段 Agent”，`N` 是刚结束的 aid；重试时为“上一次尝试”，`N` 是被终止的旧 aid。
- 没有已登记产物时写“无”。日志取不到时省略上下文整段。
- 首阶段（`workflow_create`）的提示不变。
- 日志尾部是上一阶段 LLM 的输出，不可信；只截断，不净化。

## 6. 错误与审计

| 情形 | 错误码 | HTTP |
|---|---|---|
| Agent 仍在运行、挂起中、退出状态未知 | `abi::EAGAIN`（11） | 409 |
| 阶段 Agent 异常退出 | `abi::EINVAL`（22） | 400 |
| 状态不允许（待审时推进、对已退出的 Agent 挂起、待审时重试） | `abi::EINVAL` | 400 |
| 工单不存在 | `abi::ESRCH`（3） | 404 |
| 越权审批、越权重试 | `abi::EPERM`（1） | 403 |

审计沿用现有 RBAC 管线：推进、重试、审批都按 `required_action` 落审计。

## 7. 测试

**单元测试**

- `factory-core`：`MockRuntimeClient` 的 `exit` / `wait` / `info`；`WorkflowRecordExit` 的 WAL 重放。
- `factoryd`：现有 `a2` 等测试改为“标记 Agent 退出后再推进”；新增：运行中拒绝推进、异常退出拒绝、未知状态拒绝、非门禁阶段推进、门禁阶段进入待审、待审时推进被拒、越权审批被拒、审批后推进、在途审批只恢复、重试。

**集成测试**

- 新增 `factory/daemon/tests/c3_gate_enforcement.rs`（带等待线程的 FakeRuntime，经 `Arc<Mutex<FactoryService>>`）：
  - 运行中推进 → EAGAIN，不派发新 Agent。
  - 非门禁阶段正常退出 → 推进；提示含描述、产物、上一阶段日志尾部。
  - 门禁阶段正常退出 → `AwaitingApproval`；再推进被拒；Developer 审批 EPERM；Architect 审批后推进。
  - 运维门禁：Developer 与 Architect 审批 EPERM；OpsEngineer 审批后 `Completed`。
  - 异常退出 → EINVAL；`WorkflowRetryStage` → 同阶段新 aid。
  - 在途 `WorkflowPauseForGate` → 审批只 `resume`，不派发新 Agent；Agent 退出后推进再次进入出口门禁。
  - 重启（重新构造服务）后，门禁状态与 `last_exit` 经 WAL 恢复。
- `agentd/tests/p2_workflow_deep_gate.rs` 改到新流程：真实 DEEP 挂起 → 审批恢复 → Agent 退出 → 出口门禁 → 审批 → 下一阶段。

## 8. 验收

- macOS 本机：`factory-core`、`factory-toolbus`、`factoryd`、`agent-worker` 测试全绿。
- Linux 容器：`make test-cargo` 全绿。
- 审计报告 C3 小节补“修复状态”，只写实际跑过的结果。

## 9. 残余风险

- factoryd 停机期间退出的阶段 Agent 查不到退出状态，只能重试或驳回。
- 每个在跑工单多一个阻塞线程（factoryd 与 agentd 各一个），数量等于并发在跑的阶段 Agent 数。
- 门禁只审“Agent 正常退出加人工放行”，不校验产物内容；自动化质量门禁没有接入。
- 上一阶段的日志尾部进入下一阶段的提示，跨阶段提示注入的风险本来就存在，这里只做截断。
- 异常退出后工单仍显示 `Running`，要推进或重试时才知道失败了。
- 推进仍由人或外部调度触发。
- C4 未动；H2、H3 未动。
