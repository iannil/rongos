# H2 设计：工具调用移出全局服务锁

日期：2026-12-18。基线：本地 `master` `18463dd`（H1 已合入）。分支：`fix/h2-tool-call-outside-lock`。

## 1. 问题

`factoryd` 的全部状态在一把 `Mutex<FactoryService>` 里。

- UDS 连接线程持锁调用 `handle_uds`（`factory/daemon/src/main.rs`），HTTP 连接线程持锁调用 `handle_http`（`factory/daemon/src/http.rs`）。
- Tool Proxy 的 `Invoke` 在锁内执行工具（`factory/daemon/src/lib.rs:1064-1074` → `factory/toolbus/src/proxy.rs:424-629`）：`mcp_stdio` 拉起进程并做 MCP 握手与调用，`mcp_http` 发 HTTP 请求。限时 30 秒（`policy.default_wall_ms`，0 表示 30000），stdio 超时后另有 2 秒回收宽限。
- `ToolHealthCheck` 在锁内对每个 stdio 插件拉起进程做握手（`lib.rs:988-990` → `factory/toolbus/src/lib.rs:346-353`）。

后果：一个慢或挂死的工具让控制面读写、其他 Agent 的工具调用、HTTP 门户、`/healthz`、`/metrics`、阶段退出等待线程全部阻塞，最长约 32 秒；多个 Agent 的工具调用被串行。

审计报告第 10.8 节发布前门槛第 2 项："工具调用移出全局服务锁"。

## 2. 目标与非目标

目标：

1. 工具执行期间不持有全局服务锁。
2. 工具健康探测期间不持有全局服务锁。
3. 工具调用的并发有上限，超限时拒绝，而不是无限拉起进程。
4. 现有语义不变：停机即拒绝、失败即停、审计逐条落盘、授权与防伪校验、超时与错误码。

非目标：

- 不做取消：撤销授权或停机不杀在途调用。
- 不改超时值、错误码、审计字段。
- 不把工具进程移进沙箱。
- 不处理 H3（HTTP 连接超时与线程上限）。
- 不做可配置的并发上限。

## 3. 方案

三段式：锁内准备、锁外执行、锁内记账。

### 3.1 工具代理层

文件：`factory/toolbus/src/proxy.rs`。

```rust
/// 同时在途（已通过校验、正在执行）的 Agent 工具调用上限。
pub const MAX_INFLIGHT_TOOL_CALLS: usize = 16;

pub struct ToolProxyEngine<E: ToolExecutor> {
    pub executor: Arc<E>,
    pub grants: BTreeMap<Aid, ToolGrant>,
    pub audit_log: Vec<ToolAuditEntry>,
    pending_audit: Vec<ToolAuditEntry>,
    inflight: Arc<AtomicUsize>,
}

/// `prepare` 的结果：当场可答，或可以放到锁外执行的调用。
pub enum Prepared<E: ToolExecutor> {
    Immediate(ToolProxyResponse),
    Run(PreparedCall<E>),
}

/// 一次已通过全部校验的工具调用。拥有执行所需的一切，不借用引擎。
pub struct PreparedCall<E: ToolExecutor> {
    pub aid: Aid,
    pub slot: String,
    pub plugin_id: String,
    pub method: String,
    pub args_sha256: String,
    plugin: ToolPlugin,
    arguments: serde_json::Value,
    root: Option<PathBuf>,
    executor: Arc<E>,
    _permit: InflightPermit,
}

impl<E: ToolExecutor> PreparedCall<E> {
    /// 执行工具。只碰执行器，不碰任何服务状态。
    pub fn run(&self) -> Result<serde_json::Value, ToolExecError> {
        self.executor.execute(&self.plugin, &self.method, &self.arguments, self.root.as_deref())
    }
}

/// 在途名额。`Drop` 时归还：无论调用是跑完、被消费还是被丢弃，名额都不会泄漏。
struct InflightPermit(Arc<AtomicUsize>);
```

`prepare(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> Prepared<E>`：

- `ListTools`：与现状一致，返回 `Immediate(Tools(..))`。
- `Invoke`：
  1. 计算 `args_sha256`。
  2. 并发上限：`inflight.load() >= MAX_INFLIGHT_TOOL_CALLS` 时调用 `deny`，参数为 `deny_reason: "inflight_limit"`、`code: abi::EAGAIN`、消息 `工具调用并发已达上限: 在途 {n} / 上限 16`，返回 `Immediate`。
  3. 现有七步校验，顺序与拒绝原因不变：`ungranted`、`no_plugin`、`requires_approval`、`undeclared_method`、`schema`、`root_unavailable`、`path_escape`、`url_not_allowed`。
  4. 通过：`inflight.fetch_add(1)`，构造 `PreparedCall`（`arguments` 是路径替换后的副本），返回 `Run`。

`finish(&mut self, call: PreparedCall<E>, outcome: Result<serde_json::Value, ToolExecError>) -> ToolProxyResponse`：按 `outcome` 记一条 `allowed: true` 的审计（`deny_reason` 为 `""`、`timeout` 或 `tool_error`，`detail` 为 `ok` 或错误文本），返回与现状相同的 `Result { ok: true, output }` 或 `Err { code: abi::EINVAL, message }`。`call` 在函数结束时被丢弃，名额归还。

`handle(&mut self, registry, req) -> ToolProxyResponse` 保留为锁内包装：`prepare` 后，`Immediate` 直接返回，`Run(call)` 则 `let outcome = call.run(); self.finish(call, outcome)`。

`ToolProxyEngine::new(executor: E)` 把执行器包成 `Arc<E>`。

### 3.2 服务层

文件：`factory/daemon/src/lib.rs`。

```rust
/// 入口的第一阶段结果：当场可答，或需要放到锁外执行的慢工作。
pub enum Deferred<E: ToolExecutor> {
    Immediate(FactoryResponse),
    Tool(PreparedCall<E>),
    Health(Vec<ToolPlugin>),
}
```

- `begin_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> Deferred<E>`：停机检查；`ToolProxy` 走对端 pid 防伪（拒绝时照旧记治理审计并返回 `Immediate`），通过后调 `begin_tool_proxy`；其余请求解析 uid 角色（未登记照旧记审计并返回 `Immediate`），然后 `begin_as`。
- `begin_as(&mut self, actor: &str, role: ActorRole, request: FactoryRequest) -> Deferred<E>`：`required_action`、`authorize`、两条治理审计，与现状一致。之后按请求分流：
  - `ToolHealthCheck` 返回 `Health(self.tools.list().into_iter().cloned().collect())`。
  - `ToolProxy(_)` 返回 `Immediate(FactoryResponse::Err { code: abi::EPERM, message: "Tool Proxy 只能经 UDS 调用" })`。
  - 其余请求返回 `Immediate(self.dispatch_inner(request, actor))`。
- `begin_http(&mut self, authorization, request) -> Result<Deferred<E>, String>`：参数与 `handle_http` 相同。停机检查、`authenticate_http`（失败返回 `Err(String)`）、`begin_as`。
- `begin_tool_proxy(&mut self, preq: ToolProxyRequest) -> Deferred<E>`：`self.proxy.prepare(&self.tools, preq)`。`Immediate(resp)` 时先 `persist_tool_audit()`，再返回 `Immediate(FactoryResponse::ToolProxy(resp))`；`Run(call)` 返回 `Tool(call)`。
- `persist_tool_audit(&mut self) -> Option<FactoryResponse>`：取走 `self.proxy.drain_new_audit()`，逐条 `self.audit_log.append("tool_proxy", &entry)`。任一条失败则 `halt` 并返回 `Some(FactoryResponse::Err { code: abi::EIO, message })`，与现状逐字一致；全部成功返回 `None`。
- `finish_tool(&mut self, call: PreparedCall<E>, outcome: Result<serde_json::Value, ToolExecError>) -> FactoryResponse`：
  1. 已停机：不写内存、不写盘；打印 `factoryd: 服务已停机，工具调用结果未落盘: aid={aid} slot={slot} method={method} ({停机原因})`；返回 `FactoryResponse::Err { code: abi::EIO, message: "服务已停机: {停机原因}" }`。`call` 在此处丢弃，名额归还。
  2. 未停机：`let resp = self.proxy.finish(call, outcome);`，再 `persist_tool_audit()`，失败则返回它的 `EIO`；否则返回 `FactoryResponse::ToolProxy(resp)`。
- `finish_locked(&mut self, d: Deferred<E>) -> FactoryResponse`：`Immediate` 直接返回；`Tool(call)` 执行后 `finish_tool`；`Health(plugins)` 先取健康探测门闩 `let _gate = self.health_gate.lock().unwrap_or_else(|e| e.into_inner());`，再返回 `FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())`。探测不回调服务，持服务锁等门闩不会成环。
- `handle_uds` = `begin_uds` + `finish_locked`；`handle_http` = `begin_http` + `finish_locked`。两者的签名与对外行为不变。
- `dispatch_inner` 不再执行 `ToolProxy` 与 `ToolHealthCheck`，它们在 `begin_*` 里处理。这两个变体在 `dispatch_inner` 的 `match` 里返回 `EPERM`（防御性；`begin_as` 已在前面拦截）。

放锁入口（同一文件的自由函数）：

```rust
pub fn handle_uds_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    caller: UdsCaller,
    request: FactoryRequest,
) -> FactoryResponse
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    let deferred = svc.lock().unwrap().begin_uds(caller, request);
    match deferred {
        Deferred::Immediate(resp) => resp,
        Deferred::Tool(call) => {
            let outcome = call.run(); // 锁外
            svc.lock().unwrap().finish_tool(call, outcome) // 锁内记账
        }
        Deferred::Health(plugins) => {
            // 门闩只在短持服务锁时克隆；探测期间既不持服务锁，也只占门闩。
            let gate = svc.lock().unwrap().health_gate.clone();
            let _gate = gate.lock().unwrap_or_else(|e| e.into_inner());
            FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())
        }
    }
}
```

`handle_http_unlocked` 与它同形：参数与 `handle_http` 相同，返回 `Result<FactoryResponse, String>`；第一阶段是 `begin_http`，认证失败时返回 `Err(String)`，由 `http.rs` 照旧映射为 401（停机时 503）。

### 3.3 入口层

- `main.rs` UDS 线程：`let resp = factoryd::handle_uds_unlocked(&svc, caller, req);`，然后 `let halted = svc.lock().unwrap().is_halted();`，写回响应，`halted` 为真时照旧打印并 `exit(1)`。
- `http.rs` API 分支：把 `g.handle_http(...)` 换成 `factoryd::handle_http_unlocked(&svc, authorization.as_deref(), r)`。`Err(msg)` 分支与写完响应后的退出逻辑不变。
- `/`、`/index.html`、`/healthz`、`/metrics`、404 分支不变。

## 4. 语义

### 4.1 锁的范围

| 阶段 | 持锁 | 内容 |
|---|---|---|
| `begin` | 是 | 停机检查、身份与防伪、授权审计、并发上限、七步校验、构造 `PreparedCall` |
| `run` | 否 | 执行器调用（stdio 进程或 HTTP） |
| `finish` | 是 | 停机检查、记审计、审计落盘 |
| 健康探测 | 否 | 逐个 `ToolPlugin::health_check`；同一时刻只有一个探测在途（专用门闩，不占服务锁） |

普通请求全程持锁，行为不变。

### 4.2 并发上限

- 只计 Agent 的 `Invoke`；`ListTools` 与健康探测不计。
- 检查顺序：停机、对端 pid 防伪、上限、七步校验。没通过防伪的请求不消耗名额，也看不到当前负载。
- 超限：工具审计 `allowed: false`、`deny_reason: "inflight_limit"`；响应 `ToolProxyResponse::Err { code: abi::EAGAIN, message }`。
- 名额随 `PreparedCall` 走，`Drop` 时归还。

### 4.3 在途调用与撤销

授权以 `prepare` 时刻为准。之后授权被撤销，调用跑完或超时，结果照常记审计。Agent 被 `kill_tree` 后，它的 stdio 工具子进程最多再活 30 秒加 2 秒回收。

### 4.4 在途调用与停机

- `begin` 之前已停机：照旧 `EIO`。
- `begin` 之后、`finish_tool` 之前停机：不写内存、不写盘，stderr 打印一行，返回 `EIO`。
- 健康探测在 `begin` 之后停机：探测只读、不写任何状态，照常返回结果，进程随后按停机退出。
- `finish_tool` 自己的审计写入失败：照旧 `halt` 并返回 `EIO`。
- 等待线程与其他请求不受在途调用影响。

### 4.5 不变的行为

超时与工具错误仍返回 `EINVAL`，`deny_reason` 仍是 `timeout` / `tool_error`；审计字段不变；写完响应后停机退出不变；`handle_uds` / `handle_http` 的签名与结果不变。

唯一的行为变化：直接向 `handle_http` 传 `ToolProxy` 请求现在返回 `EPERM`。此前它会进入 `dispatch_inner` 的 ToolProxy 分支，不做 pid 防伪就执行；`http.rs` 的路由不构造这种请求，所以经 HTTP 服务不可达。

## 5. 测试

### 5.1 进程内：`factory/daemon/tests/h2_tool_call_outside_lock.rs`

用会阻塞的替身执行器（实现 `ToolExecutor`）；pid 防伪用临时 `proc_dir`（`svc.proc_dir = dir/proc`，写入 `aid=1\nparent=0\npid=5555\n`）。

1. `control_plane_is_not_blocked_while_a_tool_call_runs`：线程 A 调 `handle_uds_unlocked` 发起 `Invoke`，替身进入后阻塞并通知主线程；主线程在 1 秒内经 `handle_uds_unlocked` 完成 `SpaceList`；放行替身后线程 A 得到 `ToolProxy(Result)`，`audit.jsonl` 多一条 `tool_proxy`。
2. `the_seventeenth_concurrent_call_is_rejected_and_the_slot_comes_back`：16 个线程各自卡在替身里占满名额；第 17 个 `Invoke` 得到 `ToolProxy(Err { code: abi::EAGAIN })`，审计里有 `deny_reason: "inflight_limit"`；放行其中一个后，第 17 个再次发起得到通过。另测：直接丢弃一个 `PreparedCall`（不 `finish`）后名额归还。
3. `a_call_in_flight_survives_a_revocation`：卡住调用后撤销该 aid 的授权，放行后调用跑完并记审计。
4. `a_call_that_finishes_after_a_halt_is_not_persisted`：卡住调用后让另一个请求停机（把审计日志路径换成目录，再发一个会写审计的请求）；放行后响应是 `Err { code: abi::EIO }`，内存里的工具审计列表没有新增条目。stderr 那一行不在进程内断言。
5. `health_check_begin_only_snapshots_the_registry`：`begin_uds(ToolHealthCheck)` 返回 `Health(plugins)`，长度等于已注册插件数；对副本探测的结果与 `ToolRegistry::health_check_all()` 一致。
6. 源码门禁：`include_str!("../src/main.rs")` 不含 `handle_uds(`；`include_str!("../src/http.rs")` 不含 `handle_http(`。
7. 现有测试（`c1_tool_proxy_capability.rs`、`c2_control_plane_auth.rs`、`lib.rs` 单测、toolbus 单测）不改断言，继续通过。

### 5.2 真实进程：`factory/daemon/tests/h2_tool_call_real_process.rs`（`#[cfg(target_os = "linux")]`）

- 测试进程内起一个慢 `mcp_http` 端点：监听 `127.0.0.1:0`，读到请求后通知测试"已收到"，延迟 2 秒后回 `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`。
- `tools.d` 写一个指向该端点的 `mcp_http` 插件；agentd 替身；真实 factoryd；`RONGOS_PROC_DIR` 指向临时目录，里面 `1` 的内容是 `aid=1\nparent=0\npid=<测试进程 pid>`。
- 经 `DispatchTask` 给 aid 1 授权（替身返回 aid 1），测试进程自己连 UDS 发 `ToolProxy::Invoke { aid: 1, .. }`。
- 断言：端点收到请求后，`GET /healthz` 在 1 秒内返回；调用最终得到 `Result { ok: true }`；`audit.jsonl` 有一条 `allowed: true` 的 `tool_proxy`。

### 5.3 不做的事

- 测试不用 `mcp_stdio` 插件（宿主侧不得执行命令）。
- 不跑真实 LLM。

## 6. 残余风险

- 不取消在途调用：撤销或停机后，stdio 工具子进程最多再活约 32 秒。
- 停机退出或 factoryd 被 `kill -9` 时，在途的 stdio 工具子进程成为孤儿：它们自成进程组，看门狗线程随 factoryd 消失。本轮不处理。
- 工具进程仍在宿主以 factoryd 身份运行，未进沙箱。
- 并发上限是常量 16，不读配置。`mcp_http` 打到同一服务时的并发由插件承受。
- 健康探测不计入上限；同一时刻只允许一个健康探测在途（专用门闩，不占服务锁），并发探测不会同时拉起多个 stdio 探测进程；同时等待门闩的探测最多 4 个，超出立即返回 `EAGAIN`。`mcp_http` 探测只校验 URL 格式，不发请求。
- 真实进程测试只在 Linux 容器门禁里跑；macOS 取不到对端 pid，Tool Proxy 不可用。

## 7. 验证

- 本机：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 全部通过、无警告。
- 容器门禁：`{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log 2>&1`，非特权 linux/amd64，必须 `exit=0`。
- 不跑真实 LLM，不推送。
