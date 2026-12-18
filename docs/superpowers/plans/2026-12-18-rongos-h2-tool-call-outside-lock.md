# H2 工具调用移出全局服务锁 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 工具执行与工具健康探测不再持有 factoryd 的全局服务锁，在途工具调用有 16 的并发上限，其余语义不变。

**Architecture:** 三段式。锁内 `begin_*` 做准备（停机检查、身份与防伪、授权审计、并发上限、七步校验），锁外执行，锁内 `finish_*` 记账。`factory-toolbus` 的 `ToolProxyEngine` 拆成 `prepare` / `PreparedCall::run` / `finish`；`factoryd` 用 `Deferred` 把慢工作带出锁；`main.rs` 与 `http.rs` 改调放锁入口 `handle_uds_unlocked` / `handle_http_unlocked`。

**Tech Stack:** Rust 2021（rustc 1.97.1），`std::sync::{Arc, Mutex, Condvar}` 与 `std::sync::atomic`；workspace 成员 `factory-core`、`factory-toolbus`、`factoryd`；测试 `cargo test --offline`；容器门禁 `make test-cargo`（docker linux/amd64）。

**Spec:** `docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md`

## Global Constraints

- 宿主侧不得新增任何执行命令的路径。测试用的工具插件一律 `mcp_http`：进程内测试用不可达 URL `http://127.0.0.1:1/`，真实进程测试用测试进程内自己起的慢 `mcp_http` 端点。不允许 `mcp_stdio`。
- 不跑真实 LLM。不推送。只在分支 `fix/h2-tool-call-outside-lock` 上提交，基线是本地 `master` `18463dd`。
- 不改超时值（`DEFAULT_WALL_MS = 30_000`、`REAP_GRACE_MS = 2_000`）、错误码、审计字段。现有测试的断言一律不改。
- 精确值，原样使用：
  - `MAX_INFLIGHT_TOOL_CALLS: usize = 16`
  - 超限拒绝：`deny_reason` 为 `inflight_limit`，错误码 `abi::EAGAIN`，消息 `工具调用并发已达上限: 在途 {n} / 上限 16`
  - `begin_as` 收到 `ToolProxy`：错误码 `abi::EPERM`，消息 `Tool Proxy 只能经 UDS 调用`
  - 停机后完成的调用：stderr 行 `factoryd: 服务已停机，工具调用结果未落盘: aid={aid} slot={slot} method={method} ({停机原因})`，响应 `abi::EIO`，消息 `服务已停机: {停机原因}`，不写内存、不写盘
- 本机验证命令：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`，必须 0 失败、0 警告。
- 容器门禁命令：`{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log 2>&1`，必须 `exit=0`。
- 提交信息用英文祈使句，不加署名行。

## File Structure

| 文件 | 动作 | 责任 |
|---|---|---|
| `factory/toolbus/src/proxy.rs` | 修改 | 引擎拆成 `prepare` / `run` / `finish`；在途名额 |
| `factory/daemon/src/lib.rs` | 修改 | `Deferred`、`begin_*`、`finish_*`、放锁入口 |
| `factory/daemon/src/main.rs` | 修改 | UDS 线程改调 `handle_uds_unlocked` |
| `factory/daemon/src/http.rs` | 修改 | API 分支改调 `handle_http_unlocked` |
| `factory/daemon/tests/h2_tool_call_outside_lock.rs` | 新建 | 进程内回归与源码门禁 |
| `factory/daemon/tests/h2_tool_call_real_process.rs` | 新建 | Linux-only 真实进程回归 |
| `docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log` | 新建 | 容器门禁日志 |

行号按当前树给出，前面的任务改过文件后以内容为准。

---

### Task 1: toolbus 引擎拆成 prepare / run / finish

**Files:**
- Modify: `factory/toolbus/src/proxy.rs`（导入在第 14-15 行；`ToolGrant` 与 `ToolProxyEngine` 在第 342-365 行；`handle` 在第 424-629 行；`mod tests` 从第 632 行起）

**Interfaces:**
- Consumes: 无（第一个任务）。
- Produces（Task 2 依赖，签名必须逐字一致）：
  - `pub const MAX_INFLIGHT_TOOL_CALLS: usize = 16;`
  - `pub enum Prepared<E: ToolExecutor> { Immediate(ToolProxyResponse), Run(PreparedCall<E>) }`
  - `pub struct PreparedCall<E: ToolExecutor>`，公开字段 `aid: Aid`、`slot: String`、`plugin_id: String`、`method: String`、`args_sha256: String`；`pub fn run(&self) -> Result<serde_json::Value, ToolExecError>`
  - `ToolProxyEngine<E>::new(executor: E)`，`pub executor: Arc<E>`
  - `ToolProxyEngine<E>::prepare(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> Prepared<E>`
  - `ToolProxyEngine<E>::finish(&mut self, call: PreparedCall<E>, outcome: Result<serde_json::Value, ToolExecError>) -> ToolProxyResponse`
  - `ToolProxyEngine<E>::handle(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> ToolProxyResponse`（锁内包装，签名不变）

- [ ] **Step 1: 写失败的测试**

在 `factory/toolbus/src/proxy.rs` 的 `mod tests` 里，紧跟 `fn reasons` 之后加入：

```rust
    /// 进程内测试用的插件：mcp_http + 不可达 URL，宿主上不执行任何命令。
    fn http_plugin(id: &str, slot: &str, methods: Vec<ToolMethod>) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpHttp {
                url: "http://127.0.0.1:1/".into(),
                auth_header_env: None,
            },
            policy: ToolPolicy::default(),
            methods,
        }
    }

    fn invoke_req(aid: Aid) -> ToolProxyRequest {
        ToolProxyRequest::Invoke {
            aid,
            slot: "kb.docs".into(),
            method: "kb_search".into(),
            arguments: json!({}),
        }
    }

    fn prepared_call<E: ToolExecutor>(p: Prepared<E>) -> PreparedCall<E> {
        match p {
            Prepared::Run(call) => call,
            Prepared::Immediate(other) => panic!("应放行执行，得到 {other:?}"),
        }
    }

    #[test]
    fn the_seventeenth_in_flight_call_is_denied_and_slots_come_back() {
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin(
            "kb",
            "kb.docs",
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        let mut calls: Vec<PreparedCall<MockExec>> = (0..MAX_INFLIGHT_TOOL_CALLS)
            .map(|_| prepared_call(proxy.prepare(&reg, invoke_req(1))))
            .collect();

        match proxy.prepare(&reg, invoke_req(1)) {
            Prepared::Immediate(ToolProxyResponse::Err { code, message }) => {
                assert_eq!(code, abi::EAGAIN);
                assert_eq!(message, "工具调用并发已达上限: 在途 16 / 上限 16");
            }
            _ => panic!("第 17 个在途调用必须被拒"),
        }
        let last = proxy.audit_log.last().unwrap();
        assert!(!last.allowed);
        assert_eq!(last.deny_reason, "inflight_limit");
        assert_eq!(last.plugin_id, "", "上限拒绝发生在插件解析之前");

        // ListTools 不占名额
        assert!(matches!(
            proxy.prepare(&reg, ToolProxyRequest::ListTools { aid: 1 }),
            Prepared::Immediate(ToolProxyResponse::Tools(_))
        ));

        // 丢弃一个在途调用（不 finish）：名额归还
        drop(calls.pop());
        calls.push(prepared_call(proxy.prepare(&reg, invoke_req(1))));

        // finish 一个：名额归还，审计记 allowed: true
        let done = calls.remove(0);
        let outcome = done.run();
        assert!(matches!(proxy.finish(done, outcome), ToolProxyResponse::Result { ok: true, .. }));
        assert!(proxy.audit_log.last().unwrap().allowed);
        calls.push(prepared_call(proxy.prepare(&reg, invoke_req(1))));

        drop(calls);
    }

    #[test]
    fn finish_maps_timeout_and_tool_errors_to_the_same_audit_and_response() {
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin(
            "kb",
            "kb.docs",
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        for (err, reason, text) in [
            (ToolExecError::Timeout("超时".into()), "timeout", "超时"),
            (ToolExecError::Tool("失败".into()), "tool_error", "失败"),
        ] {
            let call = prepared_call(proxy.prepare(&reg, invoke_req(1)));
            match proxy.finish(call, Err(err)) {
                ToolProxyResponse::Err { code, message } => {
                    assert_eq!(code, abi::EINVAL);
                    assert_eq!(message, text);
                }
                other => panic!("工具错误必须映射为 Err: {other:?}"),
            }
            let last = proxy.audit_log.last().unwrap();
            assert!(last.allowed);
            assert_eq!(last.deny_reason, reason);
            assert_eq!(last.detail, text);
        }
        assert_eq!(proxy.drain_new_audit().len(), 2, "两条都进待取队列");
    }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test -p factory-toolbus --offline the_seventeenth`

Expected: 编译失败，`cannot find type 'Prepared'`、`no method named 'prepare'`。

- [ ] **Step 3: 实现拆分**

第 14 行导入改为：

```rust
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
```

`ToolGrant` 定义之后、`ToolProxyEngine` 之前加入：

```rust
/// 同时在途（已通过校验、正在执行）的 Agent 工具调用上限。
pub const MAX_INFLIGHT_TOOL_CALLS: usize = 16;
```

`ToolProxyEngine` 结构体、`new` 与新增类型整体替换为：

```rust
pub struct ToolProxyEngine<E: ToolExecutor> {
    pub executor: Arc<E>,
    pub grants: BTreeMap<Aid, ToolGrant>,
    pub audit_log: Vec<ToolAuditEntry>,
    /// handle 之后尚未被调用方取走的审计条目
    pending_audit: Vec<ToolAuditEntry>,
    /// 当前在途调用数；`InflightPermit` 持有同一份计数。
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

impl Drop for InflightPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<E: ToolExecutor> ToolProxyEngine<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor: Arc::new(executor),
            grants: BTreeMap::new(),
            audit_log: Vec::new(),
            pending_audit: Vec::new(),
            inflight: Arc::new(AtomicUsize::new(0)),
        }
    }
```

`record`、`drain_new_audit`、`restore_audit`、`grant`、`revoke`、`deny` 保持不变。

把 `handle` 改成下面三个方法。`prepare` 的 `Invoke` 分支里，原有的七步校验（槽位授权、槽位有插件、审批门禁、方法已声明、参数 schema、root 规范化与 `path_args` 约束、`url_args` 白名单）代码与拒绝原因逐字保留，只做两处改动：每个 `return self.deny(` 改成 `return Prepared::Immediate(self.deny(`；末尾的执行与记账（第 606-626 行）换成放行。

```rust
    /// 校验一次请求并决定是当场回答还是放行执行。不执行工具。
    pub fn prepare(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> Prepared<E> {
        match req {
            ToolProxyRequest::ListTools { aid } => {
                let Some(grant) = self.grants.get(&aid) else {
                    return Prepared::Immediate(ToolProxyResponse::Tools(vec![]));
                };
                let tools = grant
                    .slots
                    .iter()
                    .filter_map(|slot| registry.get_slot(slot).cloned())
                    .collect();
                Prepared::Immediate(ToolProxyResponse::Tools(tools))
            }
            ToolProxyRequest::Invoke { aid, slot, method, arguments } => {
                let args_sha256 = crate::sha256::sha256_hex(
                    serde_json::to_string(&arguments).unwrap_or_default().as_bytes(),
                );

                // 0. 并发上限：先于七步校验
                let inflight = self.inflight.load(Ordering::SeqCst);
                if inflight >= MAX_INFLIGHT_TOOL_CALLS {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        "",
                        &method,
                        &args_sha256,
                        "inflight_limit",
                        abi::EAGAIN,
                        format!("工具调用并发已达上限: 在途 {inflight} / 上限 {MAX_INFLIGHT_TOOL_CALLS}"),
                    ));
                }

                // 1-7. 原有七步校验，顺序与拒绝原因不变（此处逐字保留现有代码，
                //      每个 return self.deny( 改为 return Prepared::Immediate(self.deny( ）

                // 8. 放行：占一个在途名额，参数用替换后的副本
                self.inflight.fetch_add(1, Ordering::SeqCst);
                Prepared::Run(PreparedCall {
                    aid,
                    slot,
                    plugin_id,
                    method,
                    args_sha256,
                    plugin: plugin.clone(),
                    arguments: sanitized,
                    root,
                    executor: self.executor.clone(),
                    _permit: InflightPermit(self.inflight.clone()),
                })
            }
        }
    }

    /// 记账一次已执行的调用并给出响应。`call` 在函数结束时被丢弃，名额归还。
    pub fn finish(
        &mut self,
        call: PreparedCall<E>,
        outcome: Result<serde_json::Value, ToolExecError>,
    ) -> ToolProxyResponse {
        let PreparedCall { aid, slot, plugin_id, method, args_sha256, .. } = call;
        let (deny_reason, detail, result) = match outcome {
            Ok(output) => ("", "ok".to_string(), ToolProxyResponse::Result { ok: true, output }),
            Err(ToolExecError::Timeout(msg)) => {
                ("timeout", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
            }
            Err(ToolExecError::Tool(msg)) => {
                ("tool_error", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
            }
        };
        self.record(ToolAuditEntry {
            aid,
            slot,
            plugin_id,
            method,
            args_sha256,
            allowed: true,
            deny_reason: deny_reason.to_string(),
            detail,
        });
        result
    }

    /// 锁内包装：准备 → 执行 → 记账。
    pub fn handle(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> ToolProxyResponse {
        match self.prepare(registry, req) {
            Prepared::Immediate(resp) => resp,
            Prepared::Run(call) => {
                let outcome = call.run();
                self.finish(call, outcome)
            }
        }
    }
```

现有测试里的 `proxy.executor.calls.lock()` 经 `Arc<RecordingExec>` 自动解引用，不需要改。

- [ ] **Step 4: 跑测试确认通过**

Run: `cargo test -p factory-toolbus --offline`

Expected: 全部通过（含两个新测试与全部现有测试），0 警告。

- [ ] **Step 5: 提交**

```bash
git add factory/toolbus/src/proxy.rs
git commit -m "refactor(toolbus): split the proxy engine into prepare, run and finish"
```

---

### Task 2: 服务层 begin / finish 与放锁入口

**Files:**
- Modify: `factory/daemon/src/lib.rs`（导入在第 29 行；`handle_uds` 第 750-808 行；`handle_http` 第 811-821 行；`handle_as` 第 856-883 行；`dispatch_inner` 的 `ToolHealthCheck` 分支第 988-990 行、`ToolProxy` 分支第 1064-1074 行）
- Test: `factory/daemon/tests/h2_tool_call_outside_lock.rs`（新建）

**Interfaces:**
- Consumes: Task 1 的 `Prepared`、`PreparedCall`、`ToolExecError`。
- Produces（Task 3 依赖）：
  - `pub enum Deferred<E: ToolExecutor> { Immediate(FactoryResponse), Tool(PreparedCall<E>), Health(Vec<ToolPlugin>) }`
  - `FactoryService<R, E>::begin_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> Deferred<E>`
  - `FactoryService<R, E>::begin_as(&mut self, actor: &str, role: ActorRole, request: FactoryRequest) -> Deferred<E>`
  - `FactoryService<R, E>::begin_http(&mut self, authorization: Option<&str>, request: FactoryRequest) -> Result<Deferred<E>, String>`
  - `FactoryService<R, E>::begin_tool_proxy(&mut self, preq: ToolProxyRequest) -> Deferred<E>`
  - `FactoryService<R, E>::persist_tool_audit(&mut self) -> Option<FactoryResponse>`
  - `FactoryService<R, E>::finish_tool(&mut self, call: PreparedCall<E>, outcome: Result<serde_json::Value, ToolExecError>) -> FactoryResponse`
  - `FactoryService<R, E>::finish_locked(&mut self, d: Deferred<E>) -> FactoryResponse`
  - `pub fn handle_uds_unlocked<R, E>(svc: &Arc<Mutex<FactoryService<R, E>>>, caller: UdsCaller, request: FactoryRequest) -> FactoryResponse`
  - `pub fn handle_http_unlocked<R, E>(svc: &Arc<Mutex<FactoryService<R, E>>>, authorization: Option<&str>, request: FactoryRequest) -> Result<FactoryResponse, String>`

- [ ] **Step 1: 写失败的测试**

新建 `factory/daemon/tests/h2_tool_call_outside_lock.rs`：

```rust
//! H2 回归：工具调用与健康探测在全局服务锁之外执行，在途调用有上限。
//! 插件是 mcp_http + 不可达 URL，执行器是会阻塞的替身：宿主上不执行任何命令。

use factory_core::governance::ActorRole;
use factory_core::runtime::MockRuntimeClient;
use factory_toolbus::proxy::{ToolExecError, ToolExecutor, MAX_INFLIGHT_TOOL_CALLS};
use factory_toolbus::{ToolPlugin, ToolProxyRequest, ToolProxyResponse};
use factoryd::cred::UdsCaller;
use factoryd::{
    handle_http_unlocked, handle_uds_unlocked, Deferred, FactoryRequest, FactoryResponse,
    FactoryService,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const PLUGIN_TOML: &str = r#"id = "kb-docs"
name = "kb-docs"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/"

[[methods]]
name = "read"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;

/// 替身执行器的闸门：每次 `execute` 先报一次到，再等放行，最多等 5 秒。
/// 5 秒上限让“控制面被锁住”的回归表现为断言失败，而不是测试挂死。
#[derive(Default)]
struct Gate {
    entered: Mutex<usize>,
    entered_cv: Condvar,
    released: Mutex<bool>,
    released_cv: Condvar,
}

impl Gate {
    fn enter(&self) {
        let mut n = self.entered.lock().unwrap();
        *n += 1;
        self.entered_cv.notify_all();
    }

    fn wait_released(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut released = self.released.lock().unwrap();
        while !*released {
            let (guard, _) = self
                .released_cv
                .wait_timeout(released, Duration::from_millis(50))
                .unwrap();
            released = guard;
            assert!(Instant::now() < deadline, "替身执行器等放行超过 5 秒");
        }
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.released_cv.notify_all();
    }

    fn reset(&self) {
        *self.released.lock().unwrap() = false;
    }

    fn wait_entered(&self, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut entered = self.entered.lock().unwrap();
        while *entered < n {
            let (guard, _) = self
                .entered_cv
                .wait_timeout(entered, Duration::from_millis(50))
                .unwrap();
            entered = guard;
            assert!(Instant::now() < deadline, "10 秒内只有 {} 个调用进入执行器", *entered);
        }
    }
}

#[derive(Clone, Default)]
struct BlockingExec {
    gate: Arc<Gate>,
}

impl ToolExecutor for BlockingExec {
    fn execute(
        &self,
        _plugin: &ToolPlugin,
        _method: &str,
        _arguments: &serde_json::Value,
        _root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError> {
        self.gate.enter();
        self.gate.wait_released();
        Ok(json!({ "ok": true }))
    }
}

type Svc = Arc<Mutex<FactoryService<MockRuntimeClient, BlockingExec>>>;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["workspaces/wf", "shared", "tools.d", "proc"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), PLUGIN_TOML).unwrap();
    std::fs::write(dir.join("proc").join("1"), "aid=1\nparent=0\npid=5555\n").unwrap();
    dir
}

fn boot(dir: &Path) -> (Svc, Arc<Gate>) {
    let exec = BlockingExec::default();
    let gate = exec.gate.clone();
    let mut svc = FactoryService::with_executor(
        MockRuntimeClient::default(),
        exec,
        dir.join("factory.state.json"),
        dir.join("audit.jsonl"),
        dir.join("spaces"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("状态可加载");
    svc.proc_dir = dir.join("proc");
    svc.proxy.grant(1, ["kb.docs".to_string()], dir.join("workspaces").join("wf"));
    (Arc::new(Mutex::new(svc)), gate)
}

fn caller() -> UdsCaller {
    UdsCaller { uid: 0, gid: 0, pid: Some(5555) }
}

fn invoke() -> FactoryRequest {
    FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
        aid: 1,
        slot: "kb.docs".into(),
        method: "read".into(),
        arguments: json!({}),
    })
}

fn spawn_invoke(svc: &Svc) -> std::thread::JoinHandle<FactoryResponse> {
    let svc = svc.clone();
    std::thread::spawn(move || handle_uds_unlocked(&svc, caller(), invoke()))
}

fn tool_audit_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"kind\":\"tool_proxy\""))
        .map(ToString::to_string)
        .collect()
}

#[test]
fn control_plane_is_not_blocked_while_a_tool_call_runs() {
    let dir = tmp("not-blocked");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);

    let start = Instant::now();
    let resp = handle_uds_unlocked(&svc, caller(), FactoryRequest::SpaceList);
    let elapsed = start.elapsed();
    assert!(matches!(resp, FactoryResponse::Spaces(_)), "控制面请求应正常返回: {resp:?}");
    assert!(elapsed < Duration::from_secs(1), "工具调用在途时控制面被阻塞了 {elapsed:?}");

    gate.release();
    let resp = worker.join().unwrap();
    assert!(
        matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })),
        "{resp:?}"
    );
    assert_eq!(tool_audit_lines(&dir).len(), 1, "放行的调用必须落一条工具审计");
}

#[test]
fn the_seventeenth_concurrent_call_is_rejected_and_the_slot_comes_back() {
    let dir = tmp("cap");
    let (svc, gate) = boot(&dir);

    let workers: Vec<_> = (0..MAX_INFLIGHT_TOOL_CALLS).map(|_| spawn_invoke(&svc)).collect();
    gate.wait_entered(MAX_INFLIGHT_TOOL_CALLS);

    let denied = handle_uds_unlocked(&svc, caller(), invoke());
    match denied {
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, message }) => {
            assert_eq!(code, abi::EAGAIN);
            assert_eq!(message, "工具调用并发已达上限: 在途 16 / 上限 16");
        }
        other => panic!("第 17 个调用必须被拒: {other:?}"),
    }
    {
        let g = svc.lock().unwrap();
        let last = g.proxy.audit_log.last().unwrap();
        assert!(!last.allowed);
        assert_eq!(last.deny_reason, "inflight_limit");
    }
    assert_eq!(
        tool_audit_lines(&dir).iter().filter(|l| l.contains("inflight_limit")).count(),
        1,
        "超限拒绝也要落盘"
    );

    gate.release();
    for w in workers {
        let resp = w.join().unwrap();
        assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    }

    // 丢弃一个 PreparedCall（不 run、不 finish）后名额归还：
    // 15 个在途时第 16 个放行；丢弃它之后再放行一个，只有名额归还了才可能。
    gate.reset();
    let workers: Vec<_> = (0..MAX_INFLIGHT_TOOL_CALLS - 1).map(|_| spawn_invoke(&svc)).collect();
    gate.wait_entered(MAX_INFLIGHT_TOOL_CALLS + MAX_INFLIGHT_TOOL_CALLS - 1);
    let first = svc.lock().unwrap().begin_uds(caller(), invoke());
    assert!(matches!(first, Deferred::Tool(_)), "15 个在途时第 16 个应放行");
    drop(first);
    let second = svc.lock().unwrap().begin_uds(caller(), invoke());
    assert!(matches!(second, Deferred::Tool(_)), "丢弃 PreparedCall 后名额必须归还");
    drop(second);

    gate.release();
    for w in workers {
        let resp = w.join().unwrap();
        assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    }
}

#[test]
fn a_call_in_flight_survives_a_revocation() {
    let dir = tmp("revoke");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);
    svc.lock().unwrap().proxy.revoke(1);

    gate.release();
    let resp = worker.join().unwrap();
    assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    let g = svc.lock().unwrap();
    let last = g.proxy.audit_log.last().unwrap();
    assert!(last.allowed);
    assert_eq!(last.aid, 1);
}

#[test]
fn a_call_that_finishes_after_a_halt_is_not_persisted() {
    let dir = tmp("halt");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);

    // 让审计日志写不进去，再发一个会写审计的请求：服务停机。
    let audit = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&audit);
    std::fs::create_dir(&audit).unwrap();
    let halted = handle_uds_unlocked(&svc, caller(), FactoryRequest::SpaceList);
    assert!(matches!(halted, FactoryResponse::Err { code, .. } if code == abi::EIO), "{halted:?}");
    assert!(svc.lock().unwrap().is_halted());
    let before = svc.lock().unwrap().proxy.audit_log.len();

    gate.release();
    let resp = worker.join().unwrap();
    assert!(
        matches!(resp, FactoryResponse::Err { code, .. } if code == abi::EIO),
        "停机后完成的调用必须返回 EIO: {resp:?}"
    );
    assert_eq!(svc.lock().unwrap().proxy.audit_log.len(), before, "停机后不得再记工具审计");
}

#[test]
fn health_check_begin_only_snapshots_the_registry() {
    let dir = tmp("health");
    let (svc, _gate) = boot(&dir);

    let mut g = svc.lock().unwrap();
    let deferred = g.begin_uds(caller(), FactoryRequest::ToolHealthCheck);
    let plugins = match deferred {
        Deferred::Health(plugins) => plugins,
        Deferred::Immediate(other) => panic!("健康探测应只取快照: {other:?}"),
        Deferred::Tool(_) => panic!("健康探测不应产生工具调用"),
    };
    assert_eq!(plugins.len(), 1);
    let reports: Vec<_> = plugins.iter().map(ToolPlugin::health_check).collect();
    assert_eq!(reports, g.tools.health_check_all());
    assert!(reports[0].healthy);
}

#[test]
fn tool_proxy_through_the_http_path_is_denied() {
    let dir = tmp("http-deny");
    let (svc, _gate) = boot(&dir);

    let deferred = svc.lock().unwrap().begin_as(
        "http-test",
        ActorRole::Admin,
        FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
    );
    match deferred {
        Deferred::Immediate(FactoryResponse::Err { code, message }) => {
            assert_eq!(code, abi::EPERM);
            assert_eq!(message, "Tool Proxy 只能经 UDS 调用");
        }
        Deferred::Immediate(other) => panic!("HTTP 路径的 Tool Proxy 必须被拒: {other:?}"),
        _ => panic!("HTTP 路径的 Tool Proxy 必须当场被拒"),
    }
}

#[test]
fn the_http_unlocked_entry_runs_a_health_check_and_denies_tool_proxy() {
    let dir = tmp("http-entry");
    let (svc, _gate) = boot(&dir);
    svc.lock()
        .unwrap()
        .tokens
        .insert("h2-token", "h2-test".into(), ActorRole::Admin)
        .expect("令牌可登记");

    let health =
        handle_http_unlocked(&svc, Some("Bearer h2-token"), FactoryRequest::ToolHealthCheck).expect("令牌有效");
    match health {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 1);
            assert!(reports[0].healthy);
        }
        other => panic!("预期 ToolHealth，得到 {other:?}"),
    }

    let denied = handle_http_unlocked(
        &svc,
        Some("Bearer h2-token"),
        FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
    )
    .expect("令牌有效");
    match denied {
        FactoryResponse::Err { code, message } => {
            assert_eq!(code, abi::EPERM);
            assert_eq!(message, "Tool Proxy 只能经 UDS 调用");
        }
        other => panic!("HTTP 入口的 Tool Proxy 必须被拒，得到 {other:?}"),
    }

    assert!(
        handle_http_unlocked(&svc, None, FactoryRequest::SpaceList).is_err(),
        "没有令牌必须认证失败"
    );
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test -p factoryd --offline --test h2_tool_call_outside_lock`

Expected: 编译失败，`cannot find function 'handle_uds_unlocked'`、`cannot find type 'Deferred'`。

- [ ] **Step 3: 实现服务层**

`factory/daemon/src/lib.rs` 第 29 行导入改为：

```rust
use factory_toolbus::proxy::{
    LocalToolExecutor, Prepared, PreparedCall, ToolAuditEntry, ToolExecError, ToolExecutor,
    ToolProxyEngine, AUDIT_MEM_CAP,
};
```

`FactoryResponse` 定义之后加入：

```rust
/// 入口的第一阶段结果：当场可答，或需要放到锁外执行的慢工作。
pub enum Deferred<E: ToolExecutor> {
    Immediate(FactoryResponse),
    Tool(PreparedCall<E>),
    Health(Vec<ToolPlugin>),
}
```

把 `handle_uds`（第 750-808 行）、`handle_http`（第 811-821 行）、`handle_as`（第 856-883 行）整体替换为：

```rust
    /// UDS 入口的第一阶段（持锁）：停机检查、身份与防伪、授权审计、并发上限与七步校验。
    /// 慢工作以 `Deferred::Tool` / `Deferred::Health` 返回，由调用方在锁外完成。
    pub fn begin_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> Deferred<E> {
        if let Some(msg) = &self.halted {
            return Deferred::Immediate(FactoryResponse::Err {
                code: abi::EIO,
                message: format!("服务已停机: {msg}"),
            });
        }
        if let FactoryRequest::ToolProxy(preq) = request {
            let claimed_aid = match &preq {
                ToolProxyRequest::ListTools { aid } | ToolProxyRequest::Invoke { aid, .. } => *aid,
            };
            let Some(pid) = caller.pid else {
                let msg = "无法取得对端 pid，Tool Proxy 拒绝".to_string();
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            };
            if !cred::verify_pid_owns_aid(&self.proc_dir, pid, claimed_aid) {
                let msg = format!("SO_PEERCRED 防伪拦截: pid={pid} 冒充 aid={claimed_aid}");
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("pid:{pid}"),
                    actor_role: None,
                    action: Action::ToolManage,
                    target: format!("tool_proxy:aid={claimed_aid}"),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
            return self.begin_tool_proxy(preq);
        }
        match self.actors.resolve(caller.uid) {
            Some((actor, role)) => self.begin_as(&actor, role, request),
            None => {
                let (action, target) = required_action(&request, &self.workflows)
                    .unwrap_or((Action::ToolManage, "control".into()));
                let msg = format!("未登记的 uid={} 无权访问控制面", caller.uid);
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg })
            }
        }
    }

    /// HTTP 入口的第一阶段（持锁）。认证失败返回 `Err`，由调用方映射为 401（审计写失败导致停机时为 503）。
    pub fn begin_http(
        &mut self,
        authorization: Option<&str>,
        request: FactoryRequest,
    ) -> Result<Deferred<E>, String> {
        if let Some(msg) = &self.halted {
            return Ok(Deferred::Immediate(FactoryResponse::Err {
                code: abi::EIO,
                message: format!("服务已停机: {msg}"),
            }));
        }
        let (actor, role) = self.authenticate_http(authorization)?;
        Ok(self.begin_as(&actor, role, request))
    }

    /// 第二阶段（持锁）：RBAC 授权与两条治理审计，然后按请求分流。
    pub fn begin_as(&mut self, actor: &str, role: ActorRole, request: FactoryRequest) -> Deferred<E> {
        if let Some((action, target)) = required_action(&request, &self.workflows) {
            if let Err(msg) = authorize(role, action) {
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: actor.into(),
                    actor_role: Some(role),
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
                }
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EPERM, message: msg });
            }
            if let Err(e) = self.record_audit(GovernanceAudit {
                actor: actor.into(),
                actor_role: Some(role),
                action,
                target,
                allowed: true,
                reason: "ok".into(),
            }) {
                return Deferred::Immediate(FactoryResponse::Err { code: abi::EIO, message: e });
            }
        }
        match request {
            FactoryRequest::ToolHealthCheck => {
                Deferred::Health(self.tools.list().into_iter().cloned().collect())
            }
            FactoryRequest::ToolProxy(_) => Deferred::Immediate(FactoryResponse::Err {
                code: abi::EPERM,
                message: "Tool Proxy 只能经 UDS 调用".into(),
            }),
            other => Deferred::Immediate(self.dispatch_inner(other, actor)),
        }
    }

    /// Tool Proxy 的第一阶段（持锁）：并发上限与七步校验。当场可答的请求在这里落审计。
    /// 不做对端 pid 防伪：只有 `begin_uds` 在校验通过后才调用它。
    fn begin_tool_proxy(&mut self, preq: ToolProxyRequest) -> Deferred<E> {
        match self.proxy.prepare(&self.tools, preq) {
            Prepared::Immediate(resp) => {
                if let Some(err) = self.persist_tool_audit() {
                    return Deferred::Immediate(err);
                }
                Deferred::Immediate(FactoryResponse::ToolProxy(resp))
            }
            Prepared::Run(call) => Deferred::Tool(call),
        }
    }

    /// 把待取的工具审计逐条落盘。任一条失败即停机并返回 `EIO`。
    pub fn persist_tool_audit(&mut self) -> Option<FactoryResponse> {
        for entry in self.proxy.drain_new_audit() {
            if let Err(e) = self.audit_log.append("tool_proxy", &entry) {
                let unpersisted = serde_json::to_string(&entry).unwrap_or_default();
                let msg = self.halt(format!("审计写入失败: {e}；未落盘记录: {unpersisted}"));
                return Some(FactoryResponse::Err { code: abi::EIO, message: msg });
            }
        }
        None
    }

    /// 工具调用的第三阶段（持锁）：停机检查、记审计、审计落盘。
    pub fn finish_tool(
        &mut self,
        call: PreparedCall<E>,
        outcome: Result<serde_json::Value, ToolExecError>,
    ) -> FactoryResponse {
        if let Some(msg) = &self.halted {
            eprintln!(
                "factoryd: 服务已停机，工具调用结果未落盘: aid={} slot={} method={} ({msg})",
                call.aid, call.slot, call.method
            );
            return FactoryResponse::Err { code: abi::EIO, message: format!("服务已停机: {msg}") };
        }
        let resp = self.proxy.finish(call, outcome);
        if let Some(err) = self.persist_tool_audit() {
            return err;
        }
        FactoryResponse::ToolProxy(resp)
    }

    /// 锁内补完第一阶段的结果。入口线程应改用放锁入口。
    pub fn finish_locked(&mut self, d: Deferred<E>) -> FactoryResponse {
        match d {
            Deferred::Immediate(resp) => resp,
            Deferred::Tool(call) => {
                let outcome = call.run();
                self.finish_tool(call, outcome)
            }
            Deferred::Health(plugins) => {
                FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())
            }
        }
    }

    /// UDS 入口：Tool Proxy 凭对端 pid 归属 aid；其他请求凭对端 uid 查角色表。
    /// 锁内包装，签名与对外行为不变。
    pub fn handle_uds(&mut self, caller: UdsCaller, request: FactoryRequest) -> FactoryResponse {
        let deferred = self.begin_uds(caller, request);
        self.finish_locked(deferred)
    }

    /// HTTP 入口：`authorization` 是完整的 `Authorization` 头。锁内包装，签名与对外行为不变。
    pub fn handle_http(
        &mut self,
        authorization: Option<&str>,
        request: FactoryRequest,
    ) -> Result<FactoryResponse, String> {
        let deferred = self.begin_http(authorization, request)?;
        Ok(self.finish_locked(deferred))
    }
```

`dispatch_inner` 里两个分支改为（`ToolProxy` 不再在这里执行）：

```rust
            FactoryRequest::ToolHealthCheck => FactoryResponse::Err {
                code: abi::EPERM,
                message: "ToolHealthCheck 由 begin_as 处理".into(),
            },
```

```rust
            FactoryRequest::ToolProxy(_) => FactoryResponse::Err {
                code: abi::EPERM,
                message: "Tool Proxy 只能经 UDS 调用".into(),
            },
```

`impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E>` 块结束后，加入两个放锁入口：

```rust
/// 锁外补完第一阶段的结果：执行慢工作，再锁内记账。两个放锁入口共用这一段，
/// “执行时不持锁、只在做账时重新加锁”的顺序只写在这一处。
fn complete_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    deferred: Deferred<E>,
) -> FactoryResponse
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    match deferred {
        Deferred::Immediate(resp) => resp,
        Deferred::Tool(call) => {
            let outcome = call.run(); // 锁外
            svc.lock().unwrap().finish_tool(call, outcome) // 锁内记账
        }
        Deferred::Health(plugins) => {
            FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())
        }
    }
}

/// UDS 放锁入口：锁内准备 → 锁外执行 → 锁内记账。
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
    complete_unlocked(svc, deferred)
}

/// HTTP 放锁入口：锁内准备 → 锁外执行 → 锁内记账。认证失败返回 `Err`。
pub fn handle_http_unlocked<R, E>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
    authorization: Option<&str>,
    request: FactoryRequest,
) -> Result<FactoryResponse, String>
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    let deferred = svc.lock().unwrap().begin_http(authorization, request)?;
    Ok(complete_unlocked(svc, deferred))
}
```

`authenticate_http` 保持不变。现有测试 `every_persistence_call_site_handles_its_error` 要求每一处 `self.audit_log.append(` 与 `if let Err(` 在同一行，`persist_tool_audit` 满足。

- [ ] **Step 4: 跑测试确认通过**

Run: `cargo test -p factoryd --offline`

Expected: 新测试 6 条与全部现有 factoryd 测试通过，0 警告。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs factory/daemon/tests/h2_tool_call_outside_lock.rs
git commit -m "refactor(factoryd): return deferred work from the service entry points"
```

---

### Task 3: 入口接线与源码门禁

**Files:**
- Modify: `factory/daemon/src/main.rs`（UDS 线程第 126-130 行）
- Modify: `factory/daemon/src/http.rs`（API 分支第 238-259 行）
- Test: `factory/daemon/tests/h2_tool_call_outside_lock.rs`（追加一条测试）

**Interfaces:**
- Consumes: Task 2 的 `handle_uds_unlocked`、`handle_http_unlocked`。
- Produces: 无（后续任务不改入口）。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/tests/h2_tool_call_outside_lock.rs` 末尾追加：

```rust
#[test]
fn entry_points_do_not_call_the_locked_handlers() {
    let main = include_str!("../src/main.rs");
    let http = include_str!("../src/http.rs");
    assert!(!main.contains("handle_uds("), "main.rs 不得在持锁时调用 handle_uds");
    assert!(!http.contains("handle_http("), "http.rs 不得在持锁时调用 handle_http");
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `cargo test -p factoryd --offline --test h2_tool_call_outside_lock entry_points`

Expected: FAIL，`main.rs 不得在持锁时调用 handle_uds`。

- [ ] **Step 3: 接线**

`factory/daemon/src/main.rs` 第 126-130 行

```rust
            let (resp, halted) = {
                let mut g = svc.lock().unwrap();
                let resp = g.handle_uds(caller, req);
                (resp, g.is_halted())
            };
```

改为：

```rust
            let resp = factoryd::handle_uds_unlocked(&svc, caller, req);
            let halted = svc.lock().unwrap().is_halted();
```

`factory/daemon/src/http.rs` 第 238-259 行

```rust
                let resp = match req {
                    Ok(r) => {
                        let mut g = svc.lock().unwrap();
                        match g.handle_http(authorization.as_deref(), r) {
                            Ok(resp) => resp,
                            Err(msg) => {
                                // 认证失败时审计可能写失败并停机：已停机回 503，写完响应后退出。
                                let halted = g.is_halted();
                                let body = serde_json::json!({ "error": msg }).to_string();
                                drop(g);
                                if halted {
                                    write_http(&mut s, "503 Service Unavailable", "application/json", &body);
                                    exit_if_halted(&svc);
                                } else {
                                    write_http(&mut s, "401 Unauthorized", "application/json", &body);
                                }
                                return;
                            }
                        }
                    }
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
```

改为：

```rust
                let resp = match req {
                    Ok(r) => match crate::handle_http_unlocked(&svc, authorization.as_deref(), r) {
                        Ok(resp) => resp,
                        Err(msg) => {
                            // 认证失败时审计可能写失败并停机：已停机回 503，写完响应后退出。
                            let halted = svc.lock().unwrap().is_halted();
                            let body = serde_json::json!({ "error": msg }).to_string();
                            if halted {
                                write_http(&mut s, "503 Service Unavailable", "application/json", &body);
                                exit_if_halted(&svc);
                            } else {
                                write_http(&mut s, "401 Unauthorized", "application/json", &body);
                            }
                            return;
                        }
                    },
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
```

其余分支（`/`、`/index.html`、`/healthz`、`/metrics`、404）与写完响应后的 `exit_if_halted` 不变。

- [ ] **Step 4: 跑本机全套确认通过**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: 全部通过，0 失败，0 警告。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/main.rs factory/daemon/src/http.rs factory/daemon/tests/h2_tool_call_outside_lock.rs
git commit -m "refactor(factoryd): run tool calls outside the global service lock"
```

---

### Task 4: Linux-only 真实进程回归与容器门禁

**Files:**
- Test: `factory/daemon/tests/h2_tool_call_real_process.rs`（新建）
- Create: `docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log`（门禁输出）

**Interfaces:**
- Consumes: Task 1-3 的全部行为。
- Produces: 门禁日志。

- [ ] **Step 1: 写测试**

新建 `factory/daemon/tests/h2_tool_call_real_process.rs`：

```rust
//! H2 真实进程回归（Linux）：真实 factoryd 在途执行一个慢 mcp_http 工具调用时，
//! HTTP 门户的 /healthz 仍能在 1 秒内应答。
//! 宿主上不执行任何命令：插件是 mcp_http，指向测试进程内自己起的慢端点。
#![cfg(target_os = "linux")]

use abi::{AgentInfo, AgentState, Request, Response};
use factory_core::governance::ActorRole;
use factory_core::roles::RoleKind;
use factory_core::space::{Space, SpaceKind};
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::auth::TokenStore;
use factoryd::{FactoryRequest, FactoryResponse};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const PLUGIN_TOML: &str = r#"id = "kb-docs"
name = "kb-docs"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:__PORT__/"

[[methods]]
name = "read"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;

/// 测试内的慢 mcp_http 端点：收到一个请求后通知测试线程，延迟 2 秒再回 JSON-RPC 结果。
struct SlowEndpoint {
    port: u16,
    received: mpsc::Receiver<()>,
}

fn start_slow_endpoint() -> SlowEndpoint {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let tx = tx.clone();
            std::thread::spawn(move || {
                // 读完请求头与请求体（按 Content-Length）
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                if reader.read_exact(&mut body).is_err() {
                    return;
                }
                let _ = tx.send(());
                std::thread::sleep(Duration::from_secs(2));
                let payload = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    )
                    .as_bytes(),
                );
                let _ = s.flush();
            });
        }
    });
    SlowEndpoint { port, received: rx }
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h2-proc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("workspaces").join("wf")).unwrap();
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    std::fs::create_dir_all(dir.join("tools.d")).unwrap();
    std::fs::create_dir_all(dir.join("proc")).unwrap();
    dir
}

fn sock_path(dir: &Path) -> PathBuf {
    dir.join("factoryd.sock")
}

/// `metrics_addr` 非空时同时拉起 HTTP 门户（`RONGOS_FACTORY_METRICS_ADDR`）；为空时不启动。
fn spawn_factoryd_with(dir: &Path, metrics_addr: Option<&str>) -> Child {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        // 非 root：登记当前 uid 为 admin；root 时 uid 0 自带 Admin，不需要表。
        std::fs::write(
            dir.join("actors.toml"),
            format!("[[actor]]\nuid = {uid}\nname = \"h2-test\"\nrole = \"admin\"\n"),
        )
        .unwrap();
    }
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_factoryd"));
    cmd.env("RONGOS_FACTORY_SOCK", sock_path(dir))
        .env("RONGOS_FACTORY_STATE", dir.join("factory.state.json"))
        .env("RONGOS_FACTORY_ACTORS", dir.join("actors.toml"))
        .env("RONGOS_FACTORY_TOKENS", dir.join("tokens.toml"))
        .env("RONGOS_TOOLS_DIR", dir.join("tools.d"))
        .env("RONGOS_SHARED_ROOT", dir.join("shared"))
        .env("RONGOS_WORKSPACES_ROOT", dir.join("workspaces"))
        .env("RONGOS_PROC_DIR", dir.join("proc"))
        .env("RONGOS_GATEWAY_LEDGER", dir.join("ledger.json"))
        .env("RONGOS_SOCK", dir.join("agentd.sock"))
        .env_remove("RONGOS_FACTORY_SOCK_GROUP")
        .env_remove("RONGOS_WORKER_BUNDLE");
    match metrics_addr {
        Some(addr) => cmd.env("RONGOS_FACTORY_METRICS_ADDR", addr),
        None => cmd.env_remove("RONGOS_FACTORY_METRICS_ADDR"),
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("拉起 factoryd")
}

/// 绑定 127.0.0.1:0 取一个空闲端口后立即释放。
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// HTTP 门户在 UDS 套接字之后才绑定：连不上就重试到超时。
fn connect_http(port: u16) -> std::net::TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("HTTP 门户在 10 秒内没有监听 127.0.0.1:{port}: {e}"),
        }
    }
}

fn wait_ready(dir: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if UnixStream::connect(sock_path(dir)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("factoryd 在 10 秒内没有监听 {}", sock_path(dir).display());
}

fn call(dir: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = UnixStream::connect(sock_path(dir)).expect("连接 factoryd");
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<FactoryResponse>(&mut s).unwrap()
}

/// 测试内的 agentd 替身：只实现 factoryd 用到的请求，状态全在内存。
fn start_stub_agentd(sock: &Path) {
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock).expect("绑定 agentd 替身");
    let next_aid = Arc::new(AtomicU32::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let next_aid = next_aid.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<Request>(&mut s) else { return };
                let resp = match req {
                    Request::Spawn(_) => Response::Spawned(next_aid.fetch_add(1, Ordering::SeqCst) + 1),
                    Request::List => Response::List(vec![]),
                    Request::Info { aid } => Response::Info(AgentInfo {
                        aid,
                        parent: 0,
                        name: format!("stub-{aid}"),
                        state: AgentState::Running,
                        quota: abi::Quota::unspecified(),
                        pid: None,
                        exit: None,
                        labels: BTreeMap::new(),
                    }),
                    Request::Logs { .. } => Response::Logs(String::new()),
                    Request::Wait { .. } => Response::Err {
                        code: abi::ESRCH,
                        message: "stub: 本测试不派发工单，没有等待".into(),
                    },
                    _ => Response::Ok,
                };
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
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

#[test]
fn healthz_answers_while_a_tool_call_is_in_flight() {
    let dir = tmp("real");
    let endpoint = start_slow_endpoint();
    let plugin = PLUGIN_TOML.replace("__PORT__", &endpoint.port.to_string());
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), plugin).unwrap();
    start_stub_agentd(&dir.join("agentd.sock"));

    let mut store = TokenStore::empty();
    store.insert("h2-real-token", "h2-test".into(), ActorRole::Admin).unwrap();
    store.save(&dir.join("tokens.toml")).unwrap();

    let port = free_port();
    let mut child = spawn_factoryd_with(&dir, Some(&format!("127.0.0.1:{port}")));
    wait_ready(&dir);

    assert!(matches!(call(&dir, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let ws = dir.join("workspaces").join("wf");
    match call(
        &dir,
        FactoryRequest::DispatchTask {
            space_id: "dept-1".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "h2".into(),
            extra_quota: None,
            line: None,
        },
    ) {
        FactoryResponse::Dispatched { aid, resolved_tools, .. } => {
            assert_eq!(aid, 1);
            assert!(resolved_tools.iter().any(|t| t.starts_with("kb.docs@")), "{resolved_tools:?}");
        }
        other => panic!("派发失败: {other:?}"),
    }

    // 对端 pid 防伪：把测试进程自己的 pid 写成 aid 1 的属主
    std::fs::write(
        dir.join("proc").join("1"),
        format!("aid=1\nparent=0\npid={}\n", std::process::id()),
    )
    .unwrap();

    let worker = {
        let dir = dir.clone();
        std::thread::spawn(move || {
            call(
                &dir,
                FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                    aid: 1,
                    slot: "kb.docs".into(),
                    method: "read".into(),
                    arguments: serde_json::json!({}),
                }),
            )
        })
    };

    endpoint
        .received
        .recv_timeout(Duration::from_secs(10))
        .expect("慢端点应在 10 秒内收到工具调用");

    let start = Instant::now();
    let mut s = connect_http(port);
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let elapsed = start.elapsed();
    assert!(resp.contains("200 OK"), "/healthz 应答异常: {resp}");
    assert!(elapsed < Duration::from_secs(1), "工具调用在途时 /healthz 被阻塞了 {elapsed:?}");

    match worker.join().unwrap() {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => {
            assert_eq!(output, serde_json::json!({ "ok": true }));
        }
        other => panic!("工具调用应成功: {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let allowed = audit
        .lines()
        .filter(|l| l.contains("\"kind\":\"tool_proxy\"") && l.contains("\"allowed\":true"))
        .count();
    assert_eq!(allowed, 1, "应有一条放行的工具审计: {audit}");

    let _ = child.kill();
    let _ = child.wait();
}
```

- [ ] **Step 2: 本机编译确认**

Run: `cargo test -p factoryd --offline --test h2_tool_call_real_process`

Expected: 在 macOS 上编译通过、0 个测试运行（整个文件被 `#![cfg(target_os = "linux")]` 排除），0 警告。

- [ ] **Step 3: 跑容器门禁并存档**

Run:

```bash
{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log 2>&1
tail -n 5 docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log
```

Expected: 最后一行 `exit=0`；日志里 `h2_tool_call_real_process` 的测试通过，`0 failed`。门禁红时先修再重跑，不改写历史日志。

- [ ] **Step 4: 提交**

```bash
git add factory/daemon/tests/h2_tool_call_real_process.rs docs/superpowers/audits/evidence/h2-fix-make-test-cargo-2026-12-18.log
git commit -m "test(factoryd): prove the control plane stays responsive during a real tool call"
```

---

## 完成定义

- 四个任务都提交在 `fix/h2-tool-call-outside-lock`。
- 本机套件与容器门禁都是绿的，门禁日志已存档。
- 终审之后若改动代码树，必须重跑容器门禁并更新日志，再提交。
- 审计报告（§10.4 的 H2 行、§10.8 第 2 项、新增 H2 小节）与路线图状态行在终审通过后更新，规格 §6 的残余风险原样写入；它们不在本计划的任务里。
