# N1–N3 控制面完整性修复 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 关闭复核新发现 N1（`GovernanceCheck` 用调用方自称的身份做裁决并写审计）、N2（`tools.d` 加载失败静默退化为空工具表）、N3（`SpaceArchive` 在底座查询失败时跳过活体 Agent 校验直接归档）。

**Architecture:** 三处都在 `factory/daemon/src/lib.rs`，各自独立、互不依赖。N1 把 `GovernanceCheck` 的裁决与审计改为认证身份，并从请求里去掉自称身份的两个字段；N2 把构造期的 `unwrap_or_default()` 改为返回错误；N3 把 `if let Ok(live)` 改为 `match`，查询失败即拒绝归档。测试全部是 `lib.rs` 的 `mod tests` 里的进程内单测，不加真实进程测试。

**Tech Stack:** Rust（factoryd 守护进程）、`factory_core::governance`（RBAC 与审计）、现有 `MockRuntimeClient`。

**Spec:** 无独立规格文件。设计于 2026-12-18 在对话里经用户批准，要点写在下面的 Global Constraints 里；修复方向与审计报告 10.8 第 3 项一致。

## Global Constraints

- 宿主侧不得新增任何执行命令的路径。本计划新增的测试不得引入 `mcp_stdio` 工具插件，也不得执行任何宿主命令。
- 只改 `factory/daemon/src/lib.rs` 与 `factory/daemon/tests/h1_persistence_fail_stop.rs`；不动 `factory/core`、`factory/toolbus`、`abi`、`agentd`，不动 `main.rs`。
- 零警告：本机四包测试输出不得出现 `warning`。
- `required_action` 对 `GovernanceCheck` 仍返回 `None`：它是预检，按认证身份裁决并落审计。
- `ToolReload` 失败的行为不变：返回 `EINVAL`，保留旧注册表。
- `tools.d` 目录不存在仍视为"未配置工具"（空注册表）；只有加载失败才拒绝构造。
- `SpaceArchive` 在底座查询失败时返回 `EAGAIN`（不是 `EIO`）。
- 不新增真实进程测试；不改文档（审计报告与路线图由控制者在终审后更新）。
- 本机测试命令：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
- 容器门禁命令：`make test-cargo`
- 提交信息用各任务给出的英文 subject，不加署名行。

## File Structure

| 文件 | 职责 | 本计划里的改动 |
|---|---|---|
| `factory/daemon/src/lib.rs` | factoryd 控制面：请求枚举、RBAC 映射、入口、请求分发、进程内单测 | N1：请求枚举、`begin_as` 调用、`dispatch_inner` 签名、`GovernanceCheck` 分支；N2：`with_executor` 里的工具表加载；N3：`SpaceArchive` 分支；三个任务各自的单测 |
| `factory/daemon/tests/h1_persistence_fail_stop.rs` | H1 的停机与审计重载测试 | N1：跟上 `GovernanceCheck` 的字段变化（去掉 `actor`、`actor_role` 与不再使用的 `ActorRole` 导入） |
| `docs/superpowers/audits/evidence/n1-n3-fix-make-test-cargo-2026-12-18.log` | 容器门禁存档 | 任务 4 生成 |

---

### Task 1: N1 — `GovernanceCheck` 按认证身份裁决并落审计

**Files:**
- Modify: `factory/daemon/src/lib.rs`（请求枚举约 147-152 行；`required_action` 注释约 292 行；`begin_as` 约 929 行；`dispatch_inner` 签名约 1034 行；`GovernanceCheck` 分支约 1183-1212 行；`mod tests` 末尾）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（第 3 行导入；约 459-469 行）
- Test: `factory/daemon/src/lib.rs` 的 `mod tests`

**Interfaces:**
- Consumes: 无（不依赖其他任务）。
- Produces: `FactoryRequest::GovernanceCheck { action: Action, target: String }`（不再有 `actor`、`actor_role`）；`fn dispatch_inner(&mut self, req: FactoryRequest, actor: &str, role: ActorRole) -> FactoryResponse`。

- [ ] **Step 1: 写失败的测试**

加在 `factory/daemon/src/lib.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）：

```rust
    #[test]
    fn governance_check_answers_for_the_authenticated_caller_only() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-govcheck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        svc.actors = ActorDirectory::from_entries(vec![(1001, "dev-tom".into(), ActorRole::Developer)]).unwrap();

        // Developer 无 SpaceManage 权限：按认证角色裁决，审计记认证身份
        let denied = svc.handle_uds(
            UdsCaller { uid: 1001, gid: 1001, pid: None },
            FactoryRequest::GovernanceCheck { action: Action::SpaceManage, target: "space:dept-x".into() },
        );
        assert!(matches!(denied, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{denied:?}");
        let last = svc.audits.last().expect("拒绝也要落审计");
        assert_eq!(last.actor, "dev-tom");
        assert_eq!(last.actor_role, Some(ActorRole::Developer));
        assert_eq!(last.action, Action::SpaceManage);
        assert_eq!(last.target, "space:dept-x");
        assert!(!last.allowed);

        // root（uid 0）恒为 Admin：放行，审计同样记认证身份
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::GovernanceCheck { action: Action::SpaceManage, target: "space:dept-x".into() },
        );
        assert!(matches!(ok, FactoryResponse::Ok), "{ok:?}");
        let last = svc.audits.last().expect("放行也要落审计");
        assert_eq!(last.actor, "root");
        assert_eq!(last.actor_role, Some(ActorRole::Admin));
        assert!(last.allowed);

        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline governance_check_answers_for_the_authenticated_caller_only`
Expected: 编译失败，`missing fields actor, actor_role in initializer of FactoryRequest::GovernanceCheck`。

- [ ] **Step 3: 实现**

请求枚举里把

```rust
    GovernanceCheck {
        actor: String,
        actor_role: ActorRole,
        action: Action,
        target: String,
    },
```

改为

```rust
    GovernanceCheck {
        action: Action,
        target: String,
    },
```

`required_action` 里把

```rust
        // GovernanceCheck 自行校验传入参数；ToolProxy 走 SO_PEERCRED PID->AID 防伪校验
        FactoryRequest::GovernanceCheck { .. } | FactoryRequest::ToolProxy(_) => None,
```

改为

```rust
        // GovernanceCheck 是"认证调用方能否执行该动作"的预检：按认证身份裁决并落审计，不走通用 RBAC；
        // ToolProxy 走 SO_PEERCRED PID->AID 防伪校验
        FactoryRequest::GovernanceCheck { .. } | FactoryRequest::ToolProxy(_) => None,
```

`begin_as` 里把

```rust
            other => Deferred::Immediate(self.dispatch_inner(other, actor)),
```

改为

```rust
            other => Deferred::Immediate(self.dispatch_inner(other, actor, role)),
```

`dispatch_inner` 的签名

```rust
    fn dispatch_inner(&mut self, req: FactoryRequest, actor: &str) -> FactoryResponse {
```

改为

```rust
    fn dispatch_inner(&mut self, req: FactoryRequest, actor: &str, role: ActorRole) -> FactoryResponse {
```

`GovernanceCheck` 分支整段替换为：

```rust
            FactoryRequest::GovernanceCheck { action, target } => {
                // 预检按认证身份裁决并落审计：请求里没有自称身份的空间。
                match authorize(role, action) {
                    Ok(()) => {
                        if let Err(e) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action,
                            target,
                            allowed: true,
                            reason: "ok".into(),
                        }) {
                            return FactoryResponse::Err { code: abi::EIO, message: e };
                        }
                        FactoryResponse::Ok
                    }
                    Err(msg) => {
                        if let Err(e) = self.record_audit(GovernanceAudit {
                            actor: actor.into(),
                            actor_role: Some(role),
                            action,
                            target,
                            allowed: false,
                            reason: msg.clone(),
                        }) {
                            return FactoryResponse::Err { code: abi::EIO, message: e };
                        }
                        FactoryResponse::Err { code: abi::EPERM, message: msg }
                    }
                }
            }
```

`factory/daemon/tests/h1_persistence_fail_stop.rs` 第 3 行

```rust
use factory_core::governance::{Action, ActorRole};
```

改为

```rust
use factory_core::governance::Action;
```

（`ActorRole` 在该文件里只被 `GovernanceCheck` 的字段用到，不去掉导入会出未使用警告。）

同一文件 `audit_list_is_capped_at_the_memory_limit` 里

```rust
            FactoryRequest::GovernanceCheck {
                actor: "a".into(),
                actor_role: ActorRole::Admin,
                action: Action::SpaceManage,
                target: format!("space:{i}"),
            },
```

改为

```rust
            FactoryRequest::GovernanceCheck {
                action: Action::SpaceManage,
                target: format!("space:{i}"),
            },
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline governance_check_answers_for_the_authenticated_caller_only`
Expected: 1 passed。

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过，0 failed，输出里没有 `warning`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs factory/daemon/tests/h1_persistence_fail_stop.rs
git commit -m "fix(factoryd): judge governance checks by the authenticated caller"
```

---

### Task 2: N2 — `tools.d` 加载失败时拒绝构造

**Files:**
- Modify: `factory/daemon/src/lib.rs`（`with_executor` 约 475 行；`mod tests` 末尾）
- Test: `factory/daemon/src/lib.rs` 的 `mod tests`

**Interfaces:**
- Consumes: 无。
- Produces: 无对外签名变化。`FactoryService::with_executor` / `FactoryService::new` 的 `Err(String)` 现在也承载工具目录加载失败，错误文本形如 `加载工具目录 <目录> 失败: <load_dir 的错误>`。

- [ ] **Step 1: 写失败的测试**

加在 `factory/daemon/src/lib.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）：

```rust
    #[test]
    fn a_broken_tool_manifest_stops_construction() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-tools-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("tools.d")).unwrap();
        std::fs::write(dir.join("tools.d").join("broken.toml"), "not = [toml").unwrap();
        let err = FactoryService::with_executor(
            MockRuntimeClient::default(),
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .err()
        .expect("工具清单写坏必须让构造失败");
        assert!(err.contains("broken.toml"), "错误文本应带文件名: {err}");
        assert!(err.contains("tools.d"), "错误文本应带目录: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_tool_directory_is_an_empty_registry() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-tools-none-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let svc = mk_svc(&dir);
        assert!(svc.tools.list().is_empty(), "目录不存在视为未配置工具");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline a_broken_tool_manifest_stops_construction`
Expected: 1 failed，panic 信息 `工具清单写坏必须让构造失败`（构造当前返回 `Ok`）。`a_missing_tool_directory_is_an_empty_registry` 此时应通过，它钉住不能回归的现有行为。

- [ ] **Step 3: 实现**

`with_executor` 里把

```rust
        let tools = ToolRegistry::load_dir(&tools_dir).unwrap_or_default();
```

改为

```rust
        let tools = ToolRegistry::load_dir(&tools_dir)
            .map_err(|e| format!("加载工具目录 {} 失败: {e}", tools_dir.display()))?;
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline tool`
Expected: 新增两条与既有 `tool*` 测试全部通过。

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过，0 failed，输出里没有 `warning`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "fix(factoryd): refuse to start when the tool manifests fail to load"
```

---

### Task 3: N3 — `SpaceArchive` 在底座查询失败时拒绝归档

**Files:**
- Modify: `factory/daemon/src/lib.rs`（`SpaceArchive` 分支约 1049-1077 行；`mod tests` 末尾）
- Test: `factory/daemon/src/lib.rs` 的 `mod tests`

**Interfaces:**
- Consumes: 无。
- Produces: 无对外签名变化。`SpaceArchive` 在 `runtime.list()` 返回 `Err` 时返回 `FactoryResponse::Err { code: abi::EAGAIN, message }`，`message` 含底座错误文本。

- [ ] **Step 1: 写失败的测试**

加在 `factory/daemon/src/lib.rs` 的 `mod tests` 末尾（最后一个 `}` 之前）：

```rust
    /// `list()` 返回固定结果的底座替身；其余方法委托给 `MockRuntimeClient`。
    struct FixedListRuntime {
        inner: MockRuntimeClient,
        list_result: Result<Vec<abi::AgentInfo>, String>,
    }

    impl RuntimeClient for FixedListRuntime {
        fn spawn(&self, spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
            self.inner.spawn(spec)
        }
        fn suspend(&self, aid: abi::Aid, deep: bool) -> Result<(), String> {
            self.inner.suspend(aid, deep)
        }
        fn resume(&self, aid: abi::Aid) -> Result<(), String> {
            self.inner.resume(aid)
        }
        fn kill_tree(&self, aid: abi::Aid) -> Result<(), String> {
            self.inner.kill_tree(aid)
        }
        fn info(&self, aid: abi::Aid) -> Result<abi::AgentInfo, String> {
            self.inner.info(aid)
        }
        fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
            self.list_result.clone()
        }
        fn logs(&self, aid: abi::Aid, tail_lines: usize) -> Result<String, String> {
            self.inner.logs(aid, tail_lines)
        }
        fn wait(&self, aid: abi::Aid) -> Result<abi::ExitStatus, String> {
            self.inner.wait(aid)
        }
    }

    fn svc_with_list(
        dir: &Path,
        list_result: Result<Vec<abi::AgentInfo>, String>,
    ) -> FactoryService<FixedListRuntime, MockExec> {
        FactoryService::with_executor(
            FixedListRuntime { inner: MockRuntimeClient::default(), list_result },
            MockExec,
            dir.join("factory.state.json"),
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .expect("测试目录状态可加载")
    }

    fn agent_in_space(aid: abi::Aid, space_id: &str) -> abi::AgentInfo {
        abi::AgentInfo {
            aid,
            parent: 0,
            name: format!("mock-{aid}"),
            state: abi::AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::from([("rongos.space".to_string(), space_id.to_string())]),
        }
    }

    #[test]
    fn space_archive_refuses_while_the_runtime_cannot_be_queried() {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-archive-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 底座查询失败：拒绝归档，空间仍在
        let mut svc = svc_with_list(&dir, Err("agentd 不可达".into()));
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sample_space("dept-x"))),
            FactoryResponse::Ok
        ));
        let refused = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(
            matches!(refused, FactoryResponse::Err { code, ref message } if code == abi::EAGAIN && message.contains("agentd 不可达")),
            "{refused:?}"
        );
        assert!(svc.spaces.get("dept-x").is_some(), "拒绝归档后空间必须仍在");
        drop(svc);

        // 底座可达且该空间有活体 Agent：仍然拒绝
        let mut svc = svc_with_list(&dir, Ok(vec![agent_in_space(7, "dept-x")]));
        let busy = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(matches!(busy, FactoryResponse::Err { code, .. } if code == abi::EAGAIN), "{busy:?}");
        assert!(svc.spaces.get("dept-x").is_some());
        drop(svc);

        // 底座可达且无活体 Agent：放行
        let mut svc = svc_with_list(&dir, Ok(vec![]));
        let ok = svc.handle_uds(
            UdsCaller::root(None),
            FactoryRequest::SpaceArchive { space_id: "dept-x".into() },
        );
        assert!(matches!(ok, FactoryResponse::Ok), "{ok:?}");
        assert!(svc.spaces.get("dept-x").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline space_archive_refuses_while_the_runtime_cannot_be_queried`
Expected: 1 failed。第一个断言失败：当前实现在 `list()` 出错时跳过校验，返回 `FactoryResponse::Ok`。

- [ ] **Step 3: 实现**

`SpaceArchive` 分支里把

```rust
                // 归档前校验底座无该空间活体 Agent
                if let Ok(live) = self.runtime.list() {
                    let active: Vec<Aid> = live
                        .iter()
                        .filter(|a| {
                            a.labels.get("rongos.space").map(String::as_str) == Some(space_id.as_str())
                        })
                        .map(|a| a.aid)
                        .collect();
                    if !active.is_empty() {
                        return FactoryResponse::Err {
                            code: abi::EAGAIN,
                            message: format!("空间 {space_id} 仍有活体 Agent {active:?}，禁止归档"),
                        };
                    }
                }
```

整段替换为

```rust
                // 归档前校验底座无该空间活体 Agent；查不到就拒绝，不能跳过校验
                let live = match self.runtime.list() {
                    Ok(live) => live,
                    Err(e) => {
                        return FactoryResponse::Err {
                            code: abi::EAGAIN,
                            message: format!("无法确认空间 {space_id} 是否仍有活体 Agent（底座查询失败: {e}），拒绝归档"),
                        };
                    }
                };
                let active: Vec<Aid> = live
                    .iter()
                    .filter(|a| a.labels.get("rongos.space").map(String::as_str) == Some(space_id.as_str()))
                    .map(|a| a.aid)
                    .collect();
                if !active.is_empty() {
                    return FactoryResponse::Err {
                        code: abi::EAGAIN,
                        message: format!("空间 {space_id} 仍有活体 Agent {active:?}，禁止归档"),
                    };
                }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline space_archive_refuses_while_the_runtime_cannot_be_queried`
Expected: 1 passed。

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过，0 failed，输出里没有 `warning`。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs
git commit -m "fix(factoryd): refuse to archive a space when the runtime query fails"
```

---

### Task 4: 容器门禁存档

**Files:**
- Create: `docs/superpowers/audits/evidence/n1-n3-fix-make-test-cargo-2026-12-18.log`

**Interfaces:**
- Consumes: 任务 1-3 的全部提交（`HEAD` 必须是三处修复都在的树）。
- Produces: 门禁日志，末行 `exit=0` 表示通过。

- [ ] **Step 1: 确认工作树干净且三处修复都在**

Run: `git status --porcelain`（除未跟踪的 `.DS_Store`、`.agents/` 外应为空）与 `git log --oneline -4`（应看到任务 1-3 的三个提交）。

- [ ] **Step 2: 跑容器门禁并存档**

门禁可能超过单条命令的前台时限，放后台跑并轮询到结束：

```bash
LOG=docs/superpowers/audits/evidence/n1-n3-fix-make-test-cargo-2026-12-18.log
mkdir -p docs/superpowers/audits/evidence
{ echo "commit=$(git rev-parse HEAD)"; echo "tree=$(git rev-parse 'HEAD^{tree}')"; echo "--- git status --porcelain"; git status --porcelain; echo "--- make test-cargo"; make test-cargo; echo "exit=$?"; } > "$LOG" 2>&1
```

Expected: 日志末行 `exit=0`。

- [ ] **Step 3: 核对日志**

Run: `tail -1 "$LOG"`；`grep -E '^test result' "$LOG"` 汇总通过、失败、忽略数；`grep -E 'governance_check_answers_for_the_authenticated_caller_only|a_broken_tool_manifest_stops_construction|a_missing_tool_directory_is_an_empty_registry|space_archive_refuses_while_the_runtime_cannot_be_queried' "$LOG"` 确认四条新测试都在容器里跑过。
Expected: 0 failed；四条新测试各出现一次且为 `ok`；输出里没有 `warning`。

- [ ] **Step 4: 提交**

```bash
git add docs/superpowers/audits/evidence/n1-n3-fix-make-test-cargo-2026-12-18.log
git commit -m "test(factoryd): archive the container gate for the N1-N3 fixes"
```

---

## 完成定义

- N1：`GovernanceCheck` 请求不再带 `actor`、`actor_role`；裁决与审计都用认证身份；Developer 被拒与 root 放行两条路径的单测通过。
- N2：坏清单让构造失败，错误文本带目录与文件名；目录不存在仍是空注册表。
- N3：底座查询失败时 `SpaceArchive` 返回 `EAGAIN` 且空间仍在；有活体 Agent 与无活体 Agent 两种可达情形保持原行为。
- 本机四包全绿、零警告；容器门禁 `exit=0` 并存档。
- 终审后由控制者更新审计报告与路线图（不在本计划内）。
