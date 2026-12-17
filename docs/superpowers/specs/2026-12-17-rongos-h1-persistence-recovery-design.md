# rongos 持久化错误处理与重启恢复设计（H1）

> 日期：2026-12-17  
> 分支：待建 `fix/h1-persistence-recovery`（基线本地 `master` `3598ad4`）  
> 关联：[应用层生产就绪审计](../audits/2026-12-17-rongos-app-layer-production-readiness-audit.md) §5 H1、§10.4、§10.8 第 1 项  
> 状态：设计已确认，待实现

---

## 1. 问题

`factory/*` 控制面的持久化有四类缺陷（行号对应基线 `3598ad4`）：

1. **快照损坏静默清空**。`FactoryWal::load`（`factory/core/src/wal.rs:127-131`）对快照用 `read_to_string(...).ok().and_then(parse).ok().unwrap_or_default()`：文件不存在、读不出、解析失败都变成空状态，不打日志；下一次压缩再把空状态写成新快照，旧的压缩历史被永久覆盖。
2. **写入错误被吞**。`factory/daemon/src/lib.rs` 里 20 个 `persist_wal` 调用点中 14 处是 `let _ =`；另外 6 处虽返回错误，但内存已经改完且不回滚，磁盘与内存不一致。`record_audit`（`lib.rs:537-540`）和 Tool Proxy 审计追加（`lib.rs:840-847`）的磁盘错误也是 `let _ =`。`compact` 清空 WAL 的错误被 `let _ =`（`wal.rs:195`）。`workflow_advance` 记录产物时还丢弃了 `record_artifact` 的内存校验错误（`lib.rs:1426-1433`）。
3. **工具授权与审计列表不持久化**。`ToolProxyEngine.grants`（`factory/toolbus/src/proxy.rs:348`）、`FactoryService.audits`（`lib.rs:321`）、`proxy.audit_log`（`proxy.rs:349`）只在内存，重启即失；两个审计列表没有上限。重启后 `ListTools` 返回空、`Invoke` 被拒 `ungranted`。
4. **没有真实 `kill -9` 恢复测试**。现有“崩溃”都是 drop 一个值或手写半行 WAL。

摸底时另发现两处相邻缺口：

- **压缩与重放不幂等**。`compact` 先 rename 新快照、再清空 WAL。在两者之间崩溃，或清空一直失败，重启时会把已经进了快照的 WAL 记录再重放一遍：工单历史事件与产物重复，票据操作被校验拒绝并刷日志。
- **重启后没有退出监视线程**。`watched` 启动为空，监视线程只在派发、推进、重试时起。重启前就在跑的阶段 Agent 退出后无人记录，工单停在 `Running`。

## 2. 目标与非目标

**目标**

1. 任何持久化写入失败，factoryd 不再提供任何状态：失败即停。
2. 状态读不出来就拒绝启动，不触碰状态文件。
3. 工具授权与审计列表跨重启保留，内存列表有上限。
4. 用真实 `kill -9` 做恢复测试，覆盖工单、授权与监视线程。
5. 压缩与重放幂等。
6. 重启后重新接上退出监视线程。

**非目标**

- H2（工具调用移出全局服务锁）、H3（HTTP 超时与线程上限）、H5、N1–N3、P1-1、P2–P6。
- 改底座 agentd；`abi` 只新增一个错误码常量。
- `token_add` 写 `tokens.toml` 的路径不变。
- 旧快照迁移：新增字段一律 `serde(default)`，不做清理。
- 沙箱内健康检查、真实 LLM 调用。

## 3. 持久化语义：失败即停

### 3.1 规则

- `persist_wal` 或 `record_audit` 失败 → 服务进入“已停机”：记录原因（`halted: Option<String>`），打印 `factoryd: {原因}；服务停止接受请求`，返回错误。
- 已停机后，`handle_uds` 与 `handle_http` 在入口一律拒绝，响应 `FactoryResponse::Err { code: abi::EIO, message }`（HTTP 503）；`authenticate_http` 返回 `Err(String)`，由 `http.rs` 转成 503。读请求同样拒绝，内存里没落盘的修改不会被任何人看到。
- 进程退出：
  - UDS 连接线程：把响应写回客户端后检查 `is_halted()`，为真则 `exit(1)`。
  - HTTP 连接线程：每个分支（`/`、`/index.html`、`/healthz`、`/metrics`、404、API）先看 `is_halted()`，已停机一律返回 503；写完响应后同样检查并退出。
  - 退出等待线程（`watch_stage_agent`）：`record_stage_exit` 写 WAL 失败后没有客户端可答，已停机且 `exit_on_halt` 为真时立即 `exit(1)`。
- `exit_on_halt` 默认 false，只有 `main.rs` 调 `arm_fail_stop()` 打开。进程内测试不退出，可以断言“失败的请求返回 `EIO`，之后的请求也返回 `EIO`”。

### 3.2 落点

| 位置 | 改动 |
|---|---|
| `abi/src/lib.rs` | 新增 `pub const EIO: u16 = 5;` |
| `FactoryService` 字段 | 新增 `halted: Option<String>`、`exit_on_halt: bool` |
| `FactoryService` 方法 | 新增 `arm_fail_stop(&mut self)`、`is_halted(&self) -> bool`、`fn halt(&mut self, msg: String) -> String` |
| `persist_wal` | 追加失败 → `Err(self.halt(format!("WAL 持久化失败: {e}")))` |
| `record_audit` | 改为 `-> Result<(), String>`：先追加磁盘，失败 → `halt`，消息里带上未落盘记录的 JSON；成功才进内存列表并封顶 |
| 20 个 `persist_wal` 调用点 | 统一为 `if let Err(msg) = self.persist_wal(&op) { return FactoryResponse::Err { code: abi::EIO, message: msg }; }`；原 6 处的 `EINVAL` 改为 `EIO` |
| 8 个 `record_audit` 调用点（`lib.rs:555, 567, 585, 623, 639, 649, 852, 863`） | 失败 → `EIO`；`authenticate_http` 仍返回 `Err(String)`，由 `http.rs` 见 `is_halted()` 转 503 |
| Tool Proxy 分支（`lib.rs:840-847`） | `handle` 之后取走新条目逐条落盘；任一条失败 → `halt` + `EIO` |
| `record_stage_exit` | 改为 `-> Result<(), String>`，把写 WAL 失败传出去；已停机时什么都不写并返回 `Ok(())` |
| `stage_outcome` | 改为 `-> Result<StageOutcome, String>`；4 个调用点（`lib.rs:1240, 1318, 1434, 1548`）把错误转成 `EIO` 响应 |
| `workflow_advance` 产物分支 | `record_artifact` 的 `Err` → `EINVAL` 返回，不再丢弃 |
| `http.rs` | `status_for_resp` 增加 `EIO → 503 Service Unavailable`；每个分支（`/`、`/index.html`、`/healthz`、`/metrics`、404、API）先看 `is_halted()`，已停机回 503；写完响应后检查并 `exit(1)` |
| `main.rs` | 每个连接 `write_msg` 之后检查 `is_halted()` 并 `exit(1)` |

### 3.3 防回归门禁

`factory/daemon/tests/` 里一条源码门禁测试，读 `include_str!("../src/lib.rs")`，断言：

- 不含 `let _ = self.persist_wal`，不含 `let _ = self.audit_log.append`；
- 每一处 `self.persist_wal(`、`self.record_audit(`、`self.audit_log.append(` 调用都与 `if let Err(` 在同一行。
- WAL 只能经 `wal_append` 写：`self.wal.append(` 恰好 1 处，`self.wal.compact(` 0 处。

## 4. 启动加载：读不出来就拒绝启动

### 4.1 `FactoryWal::load`

```rust
pub enum WalLoadError {
    SnapshotRead { path: PathBuf, source: std::io::Error },
    SnapshotParse { path: PathBuf, source: serde_json::Error },
    WalRead { path: PathBuf, source: std::io::Error },
}

pub fn load(&self) -> Result<FactoryStateSnapshot, WalLoadError>;
```

为 `WalLoadError` 实现 `Display`，错误文本带路径。

| 情况 | 行为 |
|---|---|
| 快照文件不存在 | 空状态 |
| 快照存在但读不出（权限、是目录等非 `NotFound` 错误） | `SnapshotRead` |
| 快照读出但解析失败（含空文件） | `SnapshotParse` |
| WAL 文件不存在 | 无记录 |
| WAL 存在但读不出 | `WalRead` |
| WAL 单行损坏或截断 | 打印行号并跳过（不变） |
| WAL 记录被当前校验拒绝 | 打印行号并跳过（不变） |

`load` 只读，不创建也不改写任何文件。

### 4.2 daemon 启动顺序

- `FactoryService::new` 与 `with_executor` 改为 `-> Result<Self, String>`；`wal.load()` 的错误与 §4.3 的审计日志读取错误都转成带路径的 `String`。
- `main.rs` 顺序改为：构造服务（加载状态）→ `with_auth` → `arm_fail_stop` → 绑定套接字 → `secure_socket` → `Arc<Mutex<_>>` → `attach_watcher` → `resume_watchers` → HTTP → 接受循环。加载失败时打印 `factoryd: 加载状态失败: {e}` 并 `exit(1)`，此时还没有绑定套接字。
- 进程内测试的构造点（`mk_svc`、`new_service` 等）改为 `.expect(...)`。

### 4.3 审计日志读取

`RotatingAuditLog::read_tail(max_lines)` 改为 `-> std::io::Result<Vec<String>>`：按字节读文件、按 `\n` 切行、逐行 `String::from_utf8_lossy`；`NotFound` → `Ok(vec![])`，其他 io 错误 → `Err`。不再用 `read_to_string`，避免半行里的多字节字符让整个文件读不出。

## 5. 压缩与重放幂等

快照新增 `#[serde(default)] pub compaction_id: Option<String>`。压缩时先往 WAL 追加一行标记 `{"__compacted__":"<id>"}`，再写快照（快照里记同一个 id），最后清空 WAL。`id` 取 `{unix_ms}-{pid}-{进程内递增序号}`。

`compact(state)` 的步骤，每一步失败都返回 `Err`：

1. 生成 id；克隆 `state`，设 `compaction_id = Some(id)`，序列化。
2. 把标记行追加到 WAL（O_APPEND、0600、`sync_data`）。
3. 写临时文件 → `sync_all` → `rename` → fsync 父目录。
4. 截断 WAL（`truncate(true)` 打开 + `sync_all`）。不再 `let _ =`。

`load` 的重放规则：

- 快照带 `compaction_id = X`：在 WAL 里找**最后一条** id 为 X 的标记行，只重放它之后的行；找不到就全部重放。
- 快照不带 id：全部重放。
- 标记行不进入 `apply`，也不打印“损坏”日志。

| 崩溃或失败位置 | 磁盘状态 | 重启后 |
|---|---|---|
| 步骤 2 之前（含标记行只写了半行） | 旧快照 + 完整 WAL | 半行按损坏跳过，全部重放 |
| 步骤 2 之后、步骤 3 的 rename 之前 | 旧快照 + WAL（含标记 X） | 标记与快照 id 不符，全部重放 |
| 步骤 3 的 rename 之后（含步骤 4 失败） | 新快照（id X）+ WAL（旧记录 + 标记 X） | 只重放标记 X 之后的行，旧记录不重复 |
| 步骤 4 之后 | 新快照 + 空 WAL | 无重放 |

**追加与压缩的约定（2026-12-17 补订，任务 5 评审发现后加入）。** `append(state, op)` 的 `state` 必须**已经包含** `op`，即重放 `op` 之后的状态。daemon 的写入点分两类：先改内存再落盘的，`self.snapshot()` 天然已含 `op`；先落盘再改内存的（`grant_tools` / `revoke_tools`）先在快照副本上算出落盘后的状态再传给 `append`：`grant_tools` 重放这条授权（过与重放相同的校验），`revoke_tools` 移除该 aid——被拒则不落盘、本次请求失败（校验失败不是落盘失败，不停机）。压缩在 `op` 写进 WAL **之后**触发：快照含 `op`，WAL 随后清空，触发压缩的那条记录不会丢，上表四个崩溃点原样成立。压缩失败时 `append` 返回 `Err`，此时 `op` 与标记行都已在 WAL 里（表中第 2 行），重启后全部重放。

追加前若 WAL 非空且末字节不是 `\n`（上次崩溃留下的半行），先补一个 `\n`，避免新记录粘在半行后面被当作损坏跳过。

## 6. 工具授权持久化

### 6.1 记录与字段

```rust
// factory/core/src/wal.rs
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolGrantRecord {
    pub slots: Vec<String>,
    pub workspace: PathBuf,
}

pub struct FactoryStateSnapshot {
    // … 现有四个 store
    #[serde(default)]
    pub tool_grants: BTreeMap<Aid, ToolGrantRecord>,
    #[serde(default)]
    pub compaction_id: Option<String>,
}

pub enum FactoryWalOp {
    // … 现有变体
    ToolGrant { aid: Aid, slots: Vec<String>, workspace: PathBuf },
    ToolRevoke { aid: Aid },
}
```

`apply`：`ToolGrant` 校验 `aid != 0`、每个槽位非空、workspace 为绝对路径，通过后覆盖写入 `tool_grants`；`ToolRevoke` 移除，不存在则无操作。校验不过返回 `Err`，由 `load` 按现有规则记日志并跳过。

toolbus 的 `ToolGrant` 没有 serde 派生，持久化类型只放在 core，由 daemon 转换。

### 6.2 写入点

新增两个私有方法，先写 WAL、再改内存。落盘失败按 §3 停机；方法内部同样在 `if let Err(` 行上调用 `self.wal_append(snap, &op)`（`grant_tools` 把错误包成 `GrantFailure::Persist`），以满足 §3.3 的门禁。传给 WAL 的快照必须已含本次记录（§5 补订）：`grant_tools` 在副本上重放这条授权，重放走的是与重启后相同的校验；`revoke_tools` 在副本上移除该 aid。

`grant_tools` 的失败分两类，调用方（`dispatch_task`）按类型区分：

```rust
enum GrantFailure {
    Invalid(String), // 校验不过：未落盘、内存不变、不停机；本次请求返回 EINVAL
    Persist(String), // 落盘失败：服务已停机；本次请求返回 EIO
}

fn grant_tools(&mut self, aid: Aid, slots: Vec<String>, workspace: PathBuf) -> Result<(), GrantFailure>;
fn revoke_tools(&mut self, aid: Aid) -> Result<(), String>;
```

派发失败时 Agent 已起跑，但没有工单认领也没有授权，调用方回收它（`kill_tree`），不留控制面不认识的孤儿。

| 位置 | 记录 |
|---|---|
| `dispatch_task` 在 `runtime.spawn` 成功后（`lib.rs:1164-1172`） | `ToolGrant` |
| `workflow_reject_gate`（`lib.rs:1392`） | `ToolRevoke` |
| `workflow_retry_stage`（`lib.rs:1559`） | `ToolRevoke` |
| `advance_to_next`（`lib.rs:1603`） | `ToolRevoke` |

`dispatch_task` 在 spawn 之前检查 `workspace_canon.to_str().is_some()`，否则返回 `EINVAL`；非 UTF-8 路径不会拖到写 WAL 时才停机。

### 6.3 压缩输入

`FactoryService::snapshot()` 把 `proxy.grants` 转成 `tool_grants` 一并带上，`compaction_id` 置 `None`。

### 6.4 重启恢复

只恢复工单当前阶段 Agent 的授权：状态为 `Running { aid }`，或 `AwaitingApproval { aid, .. }` 且 `last_exit` 不是该 aid 的工单。其余授权一律作废——不经工单直接派发（`DispatchTask`）的 Agent、已不在当前阶段的 aid、已记录退出的 aid、派发中途崩溃留下的孤儿 aid。

```rust
let live: BTreeSet<Aid> = self.workflows.list().into_iter().filter_map(|w| match w.status {
    WorkItemStatus::Running { aid } => Some(aid),
    WorkItemStatus::AwaitingApproval { aid, .. } if !w.last_exit.is_some_and(|e| e.aid == aid) => Some(aid),
    _ => None,
}).collect();
for (aid, rec) in recovered.tool_grants {
    if live.contains(&aid) {
        self.proxy.grant(aid, rec.slots, rec.workspace);
    }
}
```

## 7. 审计列表持久化与上限

- 常量：`factory_toolbus::proxy::AUDIT_MEM_CAP: usize = 1000`（toolbus，pub）；daemon 的 `AUDIT_TAIL_LINES: usize = 2 * AUDIT_MEM_CAP`。
- 启动：`with_executor` 调 `audit_log.read_tail(AUDIT_TAIL_LINES)`，出错 → 拒绝启动。逐行解析 `{"ts_ms","kind","record"}`：`kind == "governance"` → `GovernanceAudit`，`kind == "tool_proxy"` → `ToolAuditEntry`；解析不了的行跳过并打印计数。两种各自保留最后 `AUDIT_MEM_CAP` 条，由旧到新。
- 运行：`record_audit` 进内存后封顶；`proxy.audit_log` 同样封顶，超出丢最旧的。
- Tool Proxy 取新条目：`ToolProxyEngine` 新增 `pending_audit: Vec<ToolAuditEntry>`；`deny` 与执行成功路径把条目同时放进 `audit_log` 和 `pending_audit`。新增两个方法：
  - `pub fn drain_new_audit(&mut self) -> Vec<ToolAuditEntry>`：取空待取队列。
  - `pub fn restore_audit(&mut self, entries: Vec<ToolAuditEntry>)`：只进 `audit_log`，保留最后 `AUDIT_MEM_CAP` 条。

  daemon 不再用 `audit_log[before..]` 的长度差。
- `AuditList` 的响应形状不变，仍由旧到新。

## 8. 重启恢复：监视线程

新增 `pub fn resume_watchers(&mut self)`：对每个工单——状态为 `Running { aid }`，或 `AwaitingApproval { aid, .. }` 且 `last_exit` 不是该 aid——调用现有的 `watch_stage_agent(id, aid)`；`watched` 集合保证不重复起线程。底座明确回答查无此 Agent（ESRCH）等终局错误时线程退出并打印一行日志，工单不变；连接失败等暂时性错误按退避重试，上限 `WAIT_RETRY_MAX` 次，仍失败则放弃并打印日志。`main.rs` 在 `attach_watcher` 之后调用。

## 9. 测试

### 9.1 core（`wal.rs` 单元测试）

- 快照缺失 → 空状态；快照是乱码或空文件 → `SnapshotParse`；快照是目录 → `SnapshotRead`；WAL 是目录 → `WalRead`。
- 截断尾巴仍容忍（保留现有测试）。
- 压缩幂等：写入若干 `WorkflowUpdateStatus` 与 `WorkflowRecordArtifact` → 触发压缩 → 把压缩前的 WAL 内容写回（模拟 rename 后没来得及截断）→ `load` → 历史事件数与产物数与压缩前一致。
- WAL 路径换成目录后，`append` 返回 `Err`。
- `ToolGrant` / `ToolRevoke` 的重放；非法授权记录被拒绝且不进入状态；不带新字段的旧快照可读。

### 9.2 toolbus（`proxy.rs` 单元测试）

- `drain_new_audit` 每次 `handle` 后只返回本次新增的条目。
- `audit_log` 超过上限后丢最旧的。
- `restore_audit` 只进日志，不进待取队列。

### 9.3 daemon 进程内（`factory/daemon/tests/h1_persistence_fail_stop.rs`）

- WAL 写失败：构造服务后把 WAL 文件换成同名目录 → `SpaceCreate` 返回 `EIO`，随后 `SpaceList` 也返回 `EIO`，`is_halted()` 为真。
- 审计写失败：把 `audit.jsonl` 换成同名目录 → `SpaceCreate`（会落 allow 审计）返回 `EIO`，随后读请求也返回 `EIO`。
- 授权跨重启：用替身运行时发起工单 → drop → 重建 → `proxy.grants` 含该 aid；直接 `DispatchTask` 的授权不恢复；推进后旧 aid 不在。
- 审计列表跨重启与封顶：写入超过上限的治理审计 → 重建后列表长度等于上限且是最近的；`audit.jsonl` 是目录时 `FactoryService::new` 返回 `Err`。
- 状态损坏：`FactoryService::new` 对损坏快照返回 `Err`。
- §3.3 的源码门禁。
- 现有测试（`lib.rs` 单测、c1–c4）适配 `new` 的 `Result`。

### 9.4 真实进程（`factory/daemon/tests/h1_crash_recovery.rs`）

- 用 `env!("CARGO_BIN_EXE_factoryd")` 拉起真实 factoryd，所有路径指到临时目录，不设 `RONGOS_FACTORY_METRICS_ADDR`；只有 `metrics_halt_answers_503_then_the_process_exits` 设它（验证 `/metrics` 触发停机后进程退出）。
- `actors.toml`：当前 uid 非 0 时写一条 `[[actor]] uid=… name="h1-test" role="admin"`，权限 0644。
- `tools.d` 放一个能被该角色解析出的插件，使派发时 `resolved_slots` 非空；否则“已授权”与“未授权”在 Tool Proxy 上无法区分。
- agentd 替身：测试内线程监听 `RONGOS_SOCK`，按 `abi::Request` 应答——`Spawn` → 递增 aid 的 `Spawned`；`Wait` → 阻塞到测试放行后回 `Status`；`Info` → `AgentInfo`；`List` → 空；`Suspend`/`Resume`/`Kill` → `Ok`；`Logs` → 空串。

场景：

1. **恢复**：建空间 → 注册并晋升资产 → 开、分诊、解决、关闭工单 → `WorkflowCreate` → `SIGKILL` 并确认退出信号为 9 → 重启 → 核对空间、资产、工单、工单状态 `Running { aid: 1 }`、审计列表、授权都在 → 替身放行 `Wait` → 工单 `last_exit` 为 aid 1、code 0 → `WorkflowAdvance` → 替身返回 aid 2 → 再 `SIGKILL` → 重启 → 授权里 aid 1 不在、aid 2 在。授权的核对方式是读落盘的 `ToolGrant` / `ToolRevoke` 记录；Linux 上再加一次 Tool Proxy 黑盒调用（`RONGOS_PROC_DIR/<aid>` 写入 `pid=<测试进程 pid>`，`Invoke` 该槽位，响应不是“未获授权槽位”）。
2. **快照损坏**：往 `factory.state.json` 写乱码 → 启动 → 进程在超时内以非零码退出，stderr 含路径；WAL 文件字节未变，套接字未创建。
3. **失败即停**：启动后把 WAL 文件换成同名目录 → `SpaceCreate` 返回 `EIO` → 进程以退出码 1 结束（不是信号）。把 `audit.jsonl` 换成同名目录同理。

## 10. 残余风险

- spawn 成功但工单或授权记录未落盘即崩溃：底座上留下控制面不知道的 Agent；按 §6.4，它在重启后没有授权。
- Tool Proxy 的审计在工具执行之后写：触发停机的那次调用只出现在 stderr。
- 停机期间已退出、超过底座 10 秒僵尸窗口的 Agent：重启后查不到退出状态，仍需人工重试或驳回。
- 压缩幂等对应的恢复窗口无法用真实进程稳定命中，由 §9.1 的单元测试覆盖。
- WAL 文件首次创建后不 fsync 父目录：进程崩溃不受影响，断电时可能丢第一条记录。本轮不修。
- 真实进程测试里 factoryd 与测试同 uid 运行，不覆盖独立服务用户与属组的部署形态；macOS 取不到对端 pid，Tool Proxy 黑盒只在 Linux 容器门禁里跑。
- 从“已停机”到进程退出之间，正在执行的请求（例如持锁的工具调用）会跑完；它之后的请求都被拒绝。
- 审计列表重启重载只读 `audit.jsonl`，不读轮转后的 `audit.jsonl.1`；尾部窗口按行数取、不区分类型，突发大量 `tool_proxy` 记录会把治理审计挤出重载窗口。轮转文件里的记录仍在，合规取证不受影响。
- 授权恢复依赖“agentd 的 aid 不复用”。aid 单调递增依赖 agentd 的运行时快照存活：`agentd/src/table.rs` 的 `adopt_live` 从快照恢复 `next_aid`，`agentd/src/runtime.rs` 的 `load_runtime` 在快照缺失或损坏时降级为空（`next_aid` 回到 1）。快照丢失后 aid N 可能被分配给另一个 Agent；暴露面限于工单登记为当前阶段 Agent 的 aid，其余授权在下次压缩时从快照里消失。
- `token_add` 写 `tokens.toml` 失败仍返回 `EINVAL`、不停机（§2 非目标）。
- 状态目录没有独占锁：两个 factoryd 实例、或旧实例停机写盘未完就拉起新实例时，WAL 追加与压缩可能交错。本轮不修。
- `AssetRegister` 入库后回读为 `None` 时返回 `EINVAL`，内存领先磁盘且不停机；实际不可达（记录刚按该 id 插入），本轮不修。

## 11. 验证

- 本机：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 全部通过。
- 容器门禁：`{ make test-cargo; echo "exit=$?"; } > <log> 2>&1`，非特权 linux/amd64；日志存 `docs/superpowers/audits/evidence/h1-*-make-test-cargo-2026-12-17.log`。
- 不跑真实 LLM，不推送。
