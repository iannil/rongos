# H1 持久化错误处理与重启恢复 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 factoryd 的状态、工具授权与审计列表在写入失败、文件损坏和 `kill -9` 之后行为确定：写不进去就停机并报错，状态读不出就拒绝启动，授权与审计列表重启后仍在，并用真实进程 + 真实 SIGKILL 证明。

**Architecture:** `factory/core` 的 WAL 加载从“静默回退为空”改为返回类型化错误，压缩引入标记行使重放幂等；`factory/daemon` 引入“停机（halt）”状态——任何 WAL 或审计落盘失败都让该请求返回 `EIO`、之后所有请求一律被拒、进程以非零码退出；工具授权进入 WAL，审计列表启动时从 `audit.jsonl` 尾部重载，重启后重接阶段 Agent 的退出等待线程。验证分两层：进程内集成测试（`factory/daemon/tests/h1_persistence_fail_stop.rs`）和真实进程测试（`factory/daemon/tests/h1_crash_recovery.rs`，自带 agentd 替身）。

**Tech Stack:** Rust 1.97（纯 std + serde/serde_json/toml/libc，无新增依赖）；`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`；容器门禁 `make test-cargo`。

**Spec:** `docs/superpowers/specs/2026-12-17-rongos-h1-persistence-recovery-design.md`（本计划以该规格为准；规格与计划文字冲突时以规格为准）。

## Global Constraints

- 基线：本地 `master` `3598ad4`。实现只在分支 `fix/h1-persistence-recovery` 上进行；**未经用户明确要求，不建分支、不提交、不合并、不推送**（`origin` 始终不动）。
- 宿主侧不得新增任何执行命令的路径。测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。
- 持久化失败一律用错误码 `abi::EIO`（值 `5`，HTTP 映射 `503 Service Unavailable`），不得用 `EINVAL`。
- 已停机的服务拒绝**所有**请求（含只读请求），错误码同为 `EIO`。
- 读规则：文件不存在 = 空；存在但读不出或解析不了 = 拒绝启动且不动任何文件；WAL / 审计日志里单行损坏 = 跳过并打印行号或条数。
- 内存审计列表上限 `AUDIT_MEM_CAP = 1000`（toolbus 定义，pub）；daemon 读盘尾部行数 `AUDIT_TAIL_LINES = 2 * AUDIT_MEM_CAP`。
- 不改 agentd；不跑真实 LLM；不加新依赖（core 仍只用 abi / librongos / serde / serde_json）。
- 每个任务结束时本地测试全绿：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`（基线 `3598ad4` 为 95 个通过）。只做本任务需要的签名适配，现有测试必须继续通过。
- 提交信息用英文祈使句、不加署名行；日志与错误文本用中文，沿用 `factoryd: …` 前缀。
- 行宽不设限：门禁测试要求 `self.persist_wal(` / `self.record_audit(` / `self.audit_log.append(` 的每一处调用与 `if let Err(` 在同一行，不要为了格式换行。

## 文件结构

| 文件 | 责任 | 改动 |
|---|---|---|
| `abi/src/lib.rs` | 协议与错误码 | 新增 `EIO` |
| `factory/core/src/wal.rs` | 快照 + WAL：加载、压缩、重放 | 加载返回 `Result`；压缩标记与 `compaction_id`；授权记录与两条 op |
| `factory/core/src/audit.rs` | 轮转审计日志 | `read_tail` 返回 `io::Result`，按字节读 |
| `factory/toolbus/src/proxy.rs` | 工具代理引擎 | `AUDIT_MEM_CAP`、待取审计队列、恢复入口 |
| `factory/daemon/src/lib.rs` | 控制面服务 | 停机机制、全部写入点、授权持久化、审计重载、监视线程重接 |
| `factory/daemon/src/main.rs` | 启动顺序与连接线程 | 先加载后绑定；停机后退出 |
| `factory/daemon/src/http.rs` | HTTP 门户 | 503 映射；停机后退出 |
| `factory/daemon/tests/h1_persistence_fail_stop.rs` | 进程内回归 | 新建（任务 1 建，任务 3–7 追加） |
| `factory/daemon/tests/h1_crash_recovery.rs` | 真实进程回归 | 新建（任务 1 建，任务 3、4、8 追加） |
| `factory/daemon/tests/c1…c4_*.rs`、`factory/daemon/src/lib.rs` 测试辅助 | 现有测试 | 只做 `new` / `with_executor` 返回 `Result` 的适配 |

---

### Task 1: 状态加载失败即拒绝启动

**Files:**
- Modify: `factory/core/src/wal.rs`（`load`、`FactoryStateSnapshot` 不变；新增 `WalLoadError`；测试）
- Modify: `factory/daemon/src/lib.rs:344-425`（`new` / `with_executor` 返回 `Result`）、测试辅助 `mk_svc`（1717-1728）
- Modify: `factory/daemon/src/main.rs:54-119`（启动顺序）
- Modify: `factory/daemon/tests/c1_tool_proxy_capability.rs:124`、`c2_control_plane_auth.rs:148,302`、`c3_gate_enforcement.rs:156`、`c4_assembly_hardening.rs:49`
- Create: `factory/daemon/tests/h1_persistence_fail_stop.rs`
- Create: `factory/daemon/tests/h1_crash_recovery.rs`

**Interfaces:**
- Consumes: 无。
- Produces:
  - `factory_core::wal::WalLoadError { SnapshotRead { path: PathBuf, source: std::io::Error }, SnapshotParse { path: PathBuf, source: serde_json::Error }, WalRead { path: PathBuf, source: std::io::Error } }`，`#[derive(Debug)]` + `Display`（文本带路径）。
  - `FactoryWal::load(&self) -> Result<FactoryStateSnapshot, WalLoadError>`。
  - `FactoryService::new(runtime, state_path, tools_dir, shared_root, workspaces_root) -> Result<Self, String>`；`FactoryService::with_executor(runtime, executor, state_path, audit_path, spaces_root, tools_dir, shared_root, workspaces_root) -> Result<Self, String>`。
  - `factory/daemon/tests/h1_persistence_fail_stop.rs` 里的共享辅助：`type Svc = Arc<Mutex<FactoryService<SharedRuntime>>>`、`struct SharedRuntime(Arc<MockRuntimeClient>)`（实现 `RuntimeClient`，带 `exit(aid, code)`）、`tmp(name) -> PathBuf`、`new_service(&Path, &SharedRuntime) -> Result<FactoryService<SharedRuntime>, String>`、`boot(&Path, &SharedRuntime) -> Svc`、`call(&Svc, FactoryRequest) -> FactoryResponse`、`space(id) -> Space`、`err_code(&FactoryResponse) -> u16`（任务 3–7 追加测试时直接用）。

- [ ] **Step 1: 写失败的测试（core）**

在 `factory/core/src/wal.rs` 的 `mod tests` 里，把现有三个测试中的每一处 `FactoryWal::new(snap_path, 100).load()`（约 237、271、276、307 行）改成 `.load().expect("加载应成功")`，然后追加五个测试：

```rust
    #[test]
    fn load_returns_empty_state_when_snapshot_is_missing() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let recovered = FactoryWal::new(dir.join("factory.state.json"), 100)
            .load()
            .expect("快照不存在应视为空状态");
        assert!(recovered.spaces.list().is_empty());
        assert!(recovered.workflows.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_corrupt_or_unreadable_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        std::fs::write(&snap_path, "{\"spaces\":").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "解析失败必须是 SnapshotParse，得到 {err:?}");

        std::fs::write(&snap_path, "").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "空文件必须是 SnapshotParse，得到 {err:?}");

        std::fs::remove_file(&snap_path).unwrap();
        std::fs::create_dir(&snap_path).unwrap();
        let err = FactoryWal::new(snap_path, 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotRead { .. }), "读不出必须是 SnapshotRead，得到 {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unreadable_wal_but_tolerates_corrupt_lines() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        let wal = FactoryWal::new(snap_path.clone(), 100);
        std::fs::create_dir(wal.wal_path()).unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::WalRead { .. }), "WAL 读不出必须是 WalRead，得到 {err:?}");
        std::fs::remove_dir(wal.wal_path()).unwrap();

        let mut state = FactoryStateSnapshot::default();
        let sp = Space {
            id: "dept-load".into(),
            name: "load".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"half").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-load").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_tolerates_a_tail_truncated_inside_a_multibyte_character() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-utf8".into(),
            name: "P1 部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 模拟 kill -9：尾行在多字节字符中间被截断（"部" 的 UTF-8 是 E9 83 A8，只留前两个字节）
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"dept-x\",\"name\":\"\xe9\x83").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100)
            .load()
            .expect("多字节截断的尾行按单行损坏跳过，不得拒绝启动");
        assert!(recovered.spaces.get("dept-utf8").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_a_line_with_invalid_utf8_inside_a_string() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-badutf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str, name: &str| Space {
            id: id.into(),
            name: name.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let good = mk("dept-good", "好");
        state.spaces.create(good.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(good)).unwrap();

        // 第二行结构完整，但 name 里的 "部"（E9 83 A8）被改坏成 E9 83 FF：
        // 整行不再是合法 UTF-8，必须跳过，不能带替换字符重放。
        let mut line = serde_json::to_string(&FactoryWalOp::SpaceCreate(mk("dept-bad", "部门")))
            .unwrap()
            .into_bytes();
        let pos = line.windows(3).position(|w| w == [0xE9, 0x83, 0xA8]).expect("序列化结果里应有“部”的 UTF-8");
        line[pos + 2] = 0xFF;
        line.push(b'\n');
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(&line).unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-good").is_some(), "损坏行之前的记录必须恢复");
        assert!(recovered.spaces.get("dept-bad").is_none(), "含非法 UTF-8 的行必须跳过");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factory-core --offline wal::tests`
Expected: FAIL —— 编译错误（`WalLoadError` 未定义；`load()` 返回的不是 `Result`，`.expect` / `.unwrap_err` 不存在）。

- [ ] **Step 3: 实现 `WalLoadError` 与新的 `load`**

在 `factory/core/src/wal.rs` 的 `pub struct FactoryWal` 之前加入：

```rust
/// 加载状态失败的原因。三种情况都拒绝启动：快照读不出、快照解析不了、WAL 读不出。
#[derive(Debug)]
pub enum WalLoadError {
    SnapshotRead { path: PathBuf, source: std::io::Error },
    SnapshotParse { path: PathBuf, source: serde_json::Error },
    WalRead { path: PathBuf, source: std::io::Error },
}

impl std::fmt::Display for WalLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SnapshotRead { path, source } => {
                write!(f, "读取状态快照 {} 失败: {source}", path.display())
            }
            Self::SnapshotParse { path, source } => {
                write!(f, "解析状态快照 {} 失败: {source}", path.display())
            }
            Self::WalRead { path, source } => write!(f, "读取 WAL {} 失败: {source}", path.display()),
        }
    }
}
```

把整个 `pub fn load(&self) -> FactoryStateSnapshot { … }`（127-151 行）替换为：

```rust
    /// 加载快照并重放 WAL。
    /// 快照或 WAL 不存在视为空；存在但读不出 / 解析不了返回 `Err`（调用方拒绝启动）；
    /// WAL 中损坏（含非法 UTF-8）、截断或被当前校验拒绝的单行跳过并打印行号。
    pub fn load(&self) -> Result<FactoryStateSnapshot, WalLoadError> {
        let mut snap = match std::fs::read_to_string(&self.snapshot_path) {
            Ok(text) => serde_json::from_str::<FactoryStateSnapshot>(&text).map_err(|source| {
                WalLoadError::SnapshotParse { path: self.snapshot_path.clone(), source }
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FactoryStateSnapshot::default(),
            Err(source) => {
                return Err(WalLoadError::SnapshotRead { path: self.snapshot_path.clone(), source })
            }
        };
        // WAL 按字节读、逐行严格解析：某一行不是合法 UTF-8（截断或损坏）只影响这一行，
        // 不会被替换字符带进状态；只有真正的 I/O 错误才算 WalRead。
        let bytes = match std::fs::read(&self.wal_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(snap),
            Err(source) => return Err(WalLoadError::WalRead { path: self.wal_path.clone(), source }),
        };
        for (idx, line) in bytes.split(|b| *b == b'\n').enumerate() {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            match serde_json::from_slice::<FactoryWalOp>(line) {
                Ok(op) => {
                    if let Err(msg) = snap.apply(&op) {
                        eprintln!("factoryd: WAL 第 {} 行被当前校验拒绝，跳过: {msg}", idx + 1);
                    }
                }
                Err(e) => {
                    eprintln!("factoryd: WAL 第 {} 行损坏或截断({e}), 跳过", idx + 1);
                }
            }
        }
        Ok(snap)
    }
```

- [ ] **Step 4: 运行 core 测试，确认通过**

Run: `cargo test -p factory-core --offline wal::tests`
Expected: PASS（8 个测试）。

- [ ] **Step 5: 让 daemon 构造返回 `Result`（此时还没有测试，先让树能编译）**

`factory/daemon/src/lib.rs`：

- `new`（344 行起）：返回类型 `-> Self` 改为 `-> Result<Self, String>`，结尾 `Self::with_executor(…)` 不变（直接返回 `Result`）。
- `with_executor`（369 行起）：返回类型改为 `-> Result<Self, String>`；`let recovered = wal.load();` 改为 `let recovered = wal.load().map_err(|e| e.to_string())?;`；结尾的结构体字面量 `Self {` 改成 `Ok(Self {`，并在该字面量结尾的 `}` 之后补一个 `)`。
- 测试辅助 `mk_svc`（1717-1728）：`FactoryService::with_executor(` 之后在参数列表右括号后加 `.expect("测试目录状态可加载")`。

`factory/daemon/tests/` 里的四个现有测试，各自在 `FactoryService::new(` 的参数列表右括号后加 `.expect("测试目录状态可加载")`：`c1_tool_proxy_capability.rs:124`、`c2_control_plane_auth.rs:148`、`c2_control_plane_auth.rs:302`（该处后面链着 `.with_auth(…).unwrap()`，加在 `new` 之后、`with_auth` 之前）、`c3_gate_enforcement.rs:156`、`c4_assembly_hardening.rs:49`。

然后运行 `cargo build -p factoryd --offline`，把编译器指出的其余 `FactoryService::new` / `with_executor` 调用点按同样方式适配（`grep -rn "FactoryService::new\|with_executor(" factory --include="*.rs"` 可核对）。

- [ ] **Step 6: 改 `main.rs` 启动顺序**

把 `factory/daemon/src/main.rs` 的 `fn main()` 整体替换为（先加载、后绑定；加载失败不留下套接字）：

```rust
fn main() {
    let sock = factory_sock_path();
    let sock_path = PathBuf::from(&sock);

    // 先加载状态与身份表：加载失败时不得留下套接字，也不得改动任何状态文件。
    let actors_path = env_path("RONGOS_FACTORY_ACTORS", DEFAULT_ACTORS_PATH);
    let tokens_path = env_path("RONGOS_FACTORY_TOKENS", DEFAULT_TOKENS_PATH);
    let svc = FactoryService::new(
        LocalLibrongosClient,
        env_path("RONGOS_FACTORY_STATE", DEFAULT_STATE_PATH),
        env_path("RONGOS_TOOLS_DIR", DEFAULT_TOOLS_DIR),
        env_path("RONGOS_SHARED_ROOT", DEFAULT_SHARED_ROOT),
        env_path("RONGOS_WORKSPACES_ROOT", DEFAULT_WORKSPACES_ROOT),
    )
    .unwrap_or_else(|e| {
        eprintln!("factoryd: 加载状态失败: {e}");
        std::process::exit(1);
    });
    let svc = svc.with_auth(&actors_path, Some(&tokens_path)).unwrap_or_else(|e| {
        eprintln!("factoryd: 加载身份表失败: {e}");
        std::process::exit(1);
    });

    if let Some(dir) = sock_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::remove_file(&sock_path);

    // 绑定期间收紧 umask，避免套接字在改权限之前对其他用户可写。
    // SAFETY: umask 只影响本进程后续创建文件的权限位，调用时还没有其他线程。
    let old_umask = unsafe { libc::umask(0o077) };
    let listener = UnixListener::bind(&sock_path).unwrap_or_else(|e| {
        unsafe { libc::umask(old_umask) };
        eprintln!("factoryd: 绑定 {sock} 失败: {e}");
        std::process::exit(1);
    });
    unsafe { libc::umask(old_umask) };
    secure_socket(&sock_path);

    let svc = Arc::new(Mutex::new(svc));
    svc.lock().unwrap().attach_watcher(&svc);
    if let Ok(addr) = std::env::var("RONGOS_FACTORY_METRICS_ADDR") {
        if !addr.is_empty() {
            if let Err(e) = factoryd::http::spawn_portal_server(addr, svc.clone()) {
                eprintln!("factoryd: {e}");
                std::process::exit(1);
            }
        }
    }
    eprintln!("factoryd: listening on {sock}");

    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let svc = svc.clone();
        std::thread::spawn(move || {
            let Some(caller) = peer_caller(&s) else {
                let _ = write_msg(
                    &mut s,
                    &FactoryResponse::Err {
                        code: abi::EPERM,
                        message: "无法取得对端身份".into(),
                    },
                );
                return;
            };
            let Ok(req) = read_msg::<FactoryRequest>(&mut s) else { return };
            let resp = svc.lock().unwrap().handle_uds(caller, req);
            let _ = write_msg(&mut s, &resp);
        });
    }
}
```

- [ ] **Step 7: 新建进程内测试文件 `factory/daemon/tests/h1_persistence_fail_stop.rs`**

```rust
//! H1 回归：状态损坏拒绝启动、持久化失败即停、授权与审计列表跨重启保留、监视线程重接。

use factory_core::runtime::{MockRuntimeClient, RuntimeClient};
use factory_core::space::{Space, SpaceKind};
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 跨“重启”共享的底座替身：真实世界里 agentd 的 aid 不会因 factoryd 重启而重来，
/// 所以同一个 `MockRuntimeClient` 要活过所有 `boot`。
#[derive(Clone, Default)]
struct SharedRuntime(Arc<MockRuntimeClient>);

impl SharedRuntime {
    fn exit(&self, aid: u32, code: i32) {
        self.0.exit(aid, code)
    }
}

impl RuntimeClient for SharedRuntime {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<u32, String> {
        self.0.spawn(spec)
    }
    fn suspend(&self, aid: u32, deep: bool) -> Result<(), String> {
        self.0.suspend(aid, deep)
    }
    fn resume(&self, aid: u32) -> Result<(), String> {
        self.0.resume(aid)
    }
    fn kill_tree(&self, aid: u32) -> Result<(), String> {
        self.0.kill_tree(aid)
    }
    fn info(&self, aid: u32) -> Result<abi::AgentInfo, String> {
        self.0.info(aid)
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        self.0.list()
    }
    fn logs(&self, aid: u32, tail_lines: usize) -> Result<String, String> {
        self.0.logs(aid, tail_lines)
    }
    fn wait(&self, aid: u32) -> Result<abi::ExitStatus, String> {
        self.0.wait(aid)
    }
}

type Svc = Arc<Mutex<FactoryService<SharedRuntime>>>;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h1-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("workspaces").join("wf")).unwrap();
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    dir
}

fn new_service(dir: &Path, runtime: &SharedRuntime) -> Result<FactoryService<SharedRuntime>, String> {
    FactoryService::new(
        runtime.clone(),
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
}

fn boot(dir: &Path, runtime: &SharedRuntime) -> Svc {
    let svc = Arc::new(Mutex::new(new_service(dir, runtime).expect("状态可加载")));
    svc.lock().unwrap().attach_watcher(&svc);
    svc
}

/// 以 root 身份（Admin）走 UDS 入口发一个请求。
fn call(svc: &Svc, req: FactoryRequest) -> FactoryResponse {
    svc.lock()
        .unwrap()
        .handle_uds(UdsCaller { uid: 0, gid: 0, pid: None }, req)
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

fn err_code(resp: &FactoryResponse) -> u16 {
    match resp {
        FactoryResponse::Err { code, .. } => *code,
        other => panic!("预期 Err，得到 {other:?}"),
    }
}

#[test]
fn service_construction_refuses_corrupt_snapshot() {
    let dir = tmp("corrupt");
    std::fs::write(dir.join("factory.state.json"), "{\"spaces\":").unwrap();
    let err = new_service(&dir, &SharedRuntime::default()).err().expect("损坏快照必须让构造失败");
    assert!(err.contains("factory.state.json"), "错误文本应带路径: {err}");
    assert!(!dir.join("factory.state.wal.jsonl").exists(), "加载失败不得创建状态文件");
}
```

- [ ] **Step 8: 新建真实进程测试文件 `factory/daemon/tests/h1_crash_recovery.rs`**

```rust
//! H1 真实进程回归：拉起真实 factoryd，用 SIGKILL 打断，再重启核对恢复。

use factoryd::{FactoryRequest, FactoryResponse};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h1-proc-{name}-{}", std::process::id()));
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

fn spawn_factoryd(dir: &Path) -> Child {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        // 非 root：登记当前 uid 为 admin；root 时 uid 0 自带 Admin，不需要表。
        std::fs::write(
            dir.join("actors.toml"),
            format!("[[actor]]\nuid = {uid}\nname = \"h1-test\"\nrole = \"admin\"\n"),
        )
        .unwrap();
    }
    Command::new(env!("CARGO_BIN_EXE_factoryd"))
        .env("RONGOS_FACTORY_SOCK", sock_path(dir))
        .env("RONGOS_FACTORY_STATE", dir.join("factory.state.json"))
        .env("RONGOS_FACTORY_ACTORS", dir.join("actors.toml"))
        .env("RONGOS_FACTORY_TOKENS", dir.join("tokens.toml"))
        .env("RONGOS_TOOLS_DIR", dir.join("tools.d"))
        .env("RONGOS_SHARED_ROOT", dir.join("shared"))
        .env("RONGOS_WORKSPACES_ROOT", dir.join("workspaces"))
        .env("RONGOS_PROC_DIR", dir.join("proc"))
        .env("RONGOS_GATEWAY_LEDGER", dir.join("ledger.json"))
        .env("RONGOS_SOCK", dir.join("agentd.sock"))
        .env_remove("RONGOS_FACTORY_METRICS_ADDR")
        .env_remove("RONGOS_FACTORY_SOCK_GROUP")
        .env_remove("RONGOS_WORKER_BUNDLE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("拉起 factoryd")
}

fn wait_ready(dir: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if std::os::unix::net::UnixStream::connect(sock_path(dir)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("factoryd 在 10 秒内没有监听 {}", sock_path(dir).display());
}

fn call(dir: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = std::os::unix::net::UnixStream::connect(sock_path(dir)).expect("连接 factoryd");
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<FactoryResponse>(&mut s).unwrap()
}

fn wait_exit(child: &mut Child, secs: u64) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("factoryd 没有在 {secs} 秒内退出");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn stderr_of(child: &mut Child) -> String {
    let mut out = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut out);
    }
    out
}

#[test]
fn corrupt_snapshot_makes_factoryd_refuse_to_start() {
    let dir = tmp("corrupt-snapshot");
    std::fs::write(dir.join("factory.state.json"), "{\"spaces\":").unwrap();
    let mut child = spawn_factoryd(&dir);
    let status = wait_exit(&mut child, 10);
    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(1), "必须以退出码 1 结束: {status:?}\n{stderr}");
    assert!(stderr.contains("factory.state.json"), "stderr 应带快照路径: {stderr}");
    assert_eq!(std::fs::read(dir.join("factory.state.json")).unwrap(), b"{\"spaces\":", "快照字节不得被改动");
    assert!(!sock_path(&dir).exists(), "加载失败时不得留下套接字");
    assert!(!dir.join("factory.state.wal.jsonl").exists(), "加载失败时不得创建 WAL");
}
```

- [ ] **Step 9: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（基线 95 个 + 本任务新增 7 个：core 5、进程内 1、真实进程 1；`h1_crash_recovery` 会由 cargo 自动构建 `factoryd` 可执行文件）。

- [ ] **Step 10: 提交**

```bash
git add factory/core/src/wal.rs factory/daemon/src/lib.rs factory/daemon/src/main.rs \
  factory/daemon/tests/c1_tool_proxy_capability.rs factory/daemon/tests/c2_control_plane_auth.rs \
  factory/daemon/tests/c3_gate_enforcement.rs factory/daemon/tests/c4_assembly_hardening.rs \
  factory/daemon/tests/h1_persistence_fail_stop.rs factory/daemon/tests/h1_crash_recovery.rs
git commit -m "feat(factory-core): refuse to start on unreadable or corrupt state"
```

---

### Task 2: 压缩与重放幂等

**Files:**
- Modify: `factory/core/src/wal.rs`（`FactoryStateSnapshot` 字段、`compact`、`load`、测试）
- Modify: `factory/daemon/src/lib.rs:521-528`（`snapshot()` 补 `compaction_id: None`）

**Interfaces:**
- Consumes: `FactoryWal::load -> Result<FactoryStateSnapshot, WalLoadError>`（任务 1）。
- Produces: `FactoryStateSnapshot.compaction_id: Option<String>`（`#[serde(default)]`，`Default` 为 `None`）；WAL 标记行 `{"__compacted__":"<id>"}`；`compact` 每一步失败都返回 `Err`（签名不变：`pub fn compact(&self, state: &FactoryStateSnapshot) -> std::io::Result<()>`）。

- [ ] **Step 1: 写失败的测试**

在 `factory/core/src/wal.rs` 的 `mod tests` 末尾追加：

```rust
    fn work_item(id: &str) -> WorkItem {
        WorkItem {
            id: id.into(),
            space_id: "s".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: "/w".into(),
            line: "main".into(),
            current_stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            created_at_ms: 0,
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        }
    }

    #[test]
    fn compaction_marker_keeps_replay_from_duplicating_records() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-compact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let item = work_item("wf-compact");
        state.workflows.create(item.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(item)).unwrap();

        let art = ArtifactRef { name: "design".into(), path: "design.md".into(), kind: "doc".into() };
        let art_op = FactoryWalOp::WorkflowRecordArtifact {
            id: "wf-compact".into(),
            stage: Stage::ProjectMgmt,
            artifact: art,
        };
        state.apply(&art_op).unwrap();
        wal.append(&state, &art_op).unwrap();

        let event = StageEvent {
            stage: Stage::ProjectMgmt,
            action: "advance".into(),
            detail: "d".into(),
            ts_ms: 0,
        };
        let status_op = FactoryWalOp::WorkflowUpdateStatus {
            id: "wf-compact".into(),
            stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            event,
        };
        state.apply(&status_op).unwrap();
        wal.append(&state, &status_op).unwrap();

        // 压缩前先把 WAL 内容存下来；压缩后把“旧记录 + 标记行”写回去：
        // 等价于“标记已落盘、快照已 rename、WAL 还没来得及清空”时被 kill -9（规格 §5 崩溃表第 3 行）。
        // 标记行按规格的格式从快照里的 compaction_id 重建——compact 的公开接口不暴露它写下的那一行。
        let stale = std::fs::read(wal.wal_path()).unwrap();
        wal.compact(&state).unwrap();
        let snap_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&snap_path).unwrap()).unwrap();
        let id = snap_json["compaction_id"].as_str().expect("压缩后的快照必须带 compaction_id");
        let mut crashed = stale;
        crashed.extend_from_slice(format!("{{\"__compacted__\":\"{id}\"}}\n").as_bytes());
        std::fs::write(wal.wal_path(), &crashed).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("标记命中时只重放标记之后的行");
        let w = recovered.workflows.get("wf-compact").unwrap();
        assert_eq!(w.artifacts.get("pm").map(Vec::len), Some(1), "产物不能重复");
        assert_eq!(w.history.len(), 1, "历史事件不能重复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_is_unaffected_when_the_wal_has_no_matching_marker() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-nomarker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let sp = mk("dept-a");
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();
        wal.compact(&state).unwrap(); // 快照带 compaction_id，WAL 被清空

        let sp2 = mk("dept-b");
        state.spaces.create(sp2.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp2)).unwrap(); // 清空后的新记录：WAL 里没有标记

        let recovered = FactoryWal::new(snap_path, 100).load().unwrap();
        assert!(recovered.spaces.get("dept-a").is_some());
        assert!(recovered.spaces.get("dept-b").is_some(), "没有标记时必须全部重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_reports_failure_when_the_wal_path_is_a_directory() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-append-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut wal = FactoryWal::new(dir.join("factory.state.json"), 100);
        std::fs::create_dir(wal.wal_path()).unwrap();
        let sp = Space {
            id: "dept-x".into(),
            name: "x".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        assert!(
            wal.append(&FactoryStateSnapshot::default(), &FactoryWalOp::SpaceCreate(sp)).is_err(),
            "WAL 写不进去时 append 必须返回 Err"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_reports_failure_when_the_wal_cannot_be_written() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-compact-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wal = FactoryWal::new(dir.join("factory.state.json"), 100);
        std::fs::create_dir(wal.wal_path()).unwrap(); // WAL 路径是目录：写标记必然失败
        assert!(wal.compact(&FactoryStateSnapshot::default()).is_err(), "压缩失败必须返回 Err");
        assert!(!dir.join("factory.state.json").exists(), "标记没写成功就不得替换快照");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_marker_is_on_disk_when_the_snapshot_step_fails() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-m".into(),
            name: "m".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 让步骤 2 失败：临时文件路径被一个目录占住（以写方式打开目录会失败）。
        // 规格 §5 的步骤顺序要求此时标记行已经在 WAL 里——这是整个幂等性的写入侧。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        assert!(wal.compact(&state).is_err(), "快照写不进去时 compact 必须返回 Err");
        assert!(!snap_path.exists(), "步骤 2 失败时不得留下快照");

        // 标记行是 WAL 的最后一行，id 非空。
        let bytes = std::fs::read(wal.wal_path()).unwrap();
        let last = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).last().unwrap();
        let marker: serde_json::Value = serde_json::from_slice(last).expect("最后一行必须是标记行");
        assert!(
            marker["__compacted__"].as_str().is_some_and(|id| !id.is_empty()),
            "标记行必须带非空 id"
        );

        // 旧快照没有 id：标记不匹配，全部重放（规格 §5 崩溃表第 2 行）。
        let recovered = FactoryWal::new(snap_path, 100).load().expect("标记不匹配时全部重放");
        assert!(recovered.spaces.get("dept-m").is_some(), "标记之前的记录必须重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_marker_with_a_different_id_does_not_stop_replay() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-othermarker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let a = mk("dept-a");
        state.spaces.create(a.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(a)).unwrap();
        wal.compact(&state).unwrap(); // 快照带 compaction_id = X，WAL 清空

        // WAL 里出现一条 id 不同的标记行，前面和后面各有一条记录（规格 §5 崩溃表第 2 行的形状）：
        // 快照的 id 在 WAL 里找不到匹配标记，必须全部重放——标记之前的记录不能丢。
        let mut content = Vec::new();
        for id in ["dept-b", "dept-c"] {
            content.extend_from_slice(
                serde_json::to_string(&FactoryWalOp::SpaceCreate(mk(id))).unwrap().as_bytes(),
            );
            content.push(b'\n');
            if id == "dept-b" {
                content.extend_from_slice(b"{\"__compacted__\":\"1999-1-0\"}\n");
            }
        }
        std::fs::write(wal.wal_path(), &content).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("id 不匹配的标记不得让加载失败");
        assert!(recovered.spaces.get("dept-a").is_some(), "快照里的记录必须在");
        assert!(recovered.spaces.get("dept-b").is_some(), "标记之前的记录必须重放");
        assert!(recovered.spaces.get("dept-c").is_some(), "标记之后的记录必须重放");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_marker_and_snapshot_carry_the_same_id() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-sameid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        // 快照路径被一个目录占住：步骤 2 的 rename 必然失败，带 compaction_id 的临时文件留在原地。
        std::fs::create_dir_all(&snap_path).unwrap();
        let wal = FactoryWal::new(snap_path.clone(), 100);

        assert!(wal.compact(&FactoryStateSnapshot::default()).is_err(), "rename 失败时 compact 必须返回 Err");

        // 临时文件里是带 compaction_id 的快照，WAL 最后一行是标记行：两者必须是同一个 id。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        let tmp_json: serde_json::Value = serde_json::from_slice(&std::fs::read(&tmp).unwrap()).unwrap();
        let bytes = std::fs::read(wal.wal_path()).unwrap();
        let last = bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()).last().unwrap();
        let marker: serde_json::Value = serde_json::from_slice(last).expect("最后一行必须是标记行");
        let snap_id = tmp_json["compaction_id"].as_str().expect("快照必须带 compaction_id");
        assert!(!snap_id.is_empty(), "快照的 compaction_id 不得为空");
        assert_eq!(marker["__compacted__"].as_str(), Some(snap_id), "标记行与快照必须带同一个 id");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factory-core --offline wal::tests`
Expected: FAIL —— `compaction_marker_keeps_replay_from_duplicating_records` 断言失败（产物 2 条、历史 2 条）；`compaction_reports_failure_when_the_wal_cannot_be_written` 断言失败（`compact` 返回 `Ok` 且快照被写出）；`compaction_marker_is_on_disk_when_the_snapshot_step_fails` 断言失败（WAL 最后一行不是标记行）；`compaction_marker_and_snapshot_carry_the_same_id` 失败（读不到 WAL 或快照没有 `compaction_id`）。`a_marker_with_a_different_id_does_not_stop_replay` 是对"只认 id 匹配的标记"这条规则的回归护栏，在实现前后都通过，不需要它先失败。

- [ ] **Step 3: 实现标记与幂等重放**

`factory/core/src/wal.rs`：

文件顶部 `use` 区加入 `use std::sync::atomic::{AtomicU64, Ordering};`，并加：

```rust
static COMPACTION_SEQ: AtomicU64 = AtomicU64::new(0);

/// 压缩标记 ID：时间戳 + 进程号 + 进程内序号，进程内唯一。
fn new_compaction_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    format!("{ms}-{}-{}", std::process::id(), COMPACTION_SEQ.fetch_add(1, Ordering::Relaxed))
}

/// 压缩标记行 `{"__compacted__":"<id>"}`，只用于重放定位，永不进入 `apply`。
#[derive(Serialize, Deserialize)]
struct CompactionMarker {
    #[serde(rename = "__compacted__")]
    id: String,
}

/// fsync 父目录，让 rename 的结果落盘；路径没有父目录时跳过。
fn fsync_parent(path: &Path) -> std::io::Result<()> {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => std::fs::File::open(dir)?.sync_all(),
        _ => Ok(()),
    }
}
```

`FactoryStateSnapshot` 加字段：

```rust
pub struct FactoryStateSnapshot {
    pub spaces: SpaceStore,
    pub workflows: WorkflowStore,
    pub assets: AssetCatalog,
    pub tickets: TicketStore,
    /// 产生本快照的那次压缩的 ID；旧快照没有这个字段。
    #[serde(default)]
    pub compaction_id: Option<String>,
}
```

把整个 `pub fn compact(&self, state: &FactoryStateSnapshot) -> std::io::Result<()> { … }`（按函数签名定位；任务 1 之后它在 `append` 之后、约 210 行起）替换为：

```rust
    /// 压缩：先把标记行追加进 WAL，再原子替换快照，最后清空 WAL。
    /// 任何一步失败都返回 `Err`；崩溃点与恢复结果见规格 §5。
    pub fn compact(&self, state: &FactoryStateSnapshot) -> std::io::Result<()> {
        let id = new_compaction_id();
        let mut snap = state.clone();
        snap.compaction_id = Some(id.clone());
        let body = serde_json::to_vec(&snap).map_err(std::io::Error::other)?;

        // 步骤 1：标记行落盘（O_APPEND，0600）
        if let Some(dir) = self.wal_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut marker = serde_json::to_string(&CompactionMarker { id }).map_err(std::io::Error::other)?;
        marker.push('\n');
        let mut wf = OpenOptions::new().create(true).append(true).mode(0o600).open(&self.wal_path)?;
        wf.write_all(marker.as_bytes())?;
        wf.sync_data()?;

        // 步骤 2：快照 tmp -> sync_all -> rename -> fsync 父目录
        if let Some(dir) = self.snapshot_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.snapshot_path.with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.snapshot_path)?;
        fsync_parent(&self.snapshot_path)?;

        // 步骤 3：清空 WAL（失败要报错，不吞）
        let wf = OpenOptions::new().write(true).truncate(true).open(&self.wal_path)?;
        wf.sync_all()?;
        Ok(())
    }
```

`load` 里把 `for (idx, line) in bytes.split(|b| *b == b'\n').enumerate() {` 这一段循环替换为（先定位起点、跳过标记行；仍然是按字节逐行严格解析）：

```rust
        let lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
        // 只重放“与快照同 ID 的最后一个标记”之后的行；找不到标记就全部重放。
        let start = match &snap.compaction_id {
            None => 0,
            Some(id) => lines
                .iter()
                .rposition(|l| {
                    serde_json::from_slice::<CompactionMarker>(l).is_ok_and(|m| &m.id == id)
                })
                .map_or(0, |i| i + 1),
        };
        for (idx, line) in lines.iter().enumerate().skip(start) {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            if serde_json::from_slice::<CompactionMarker>(line).is_ok() {
                continue; // 标记行永不进入 apply
            }
            match serde_json::from_slice::<FactoryWalOp>(line) {
                Ok(op) => {
                    if let Err(msg) = snap.apply(&op) {
                        eprintln!("factoryd: WAL 第 {} 行被当前校验拒绝，跳过: {msg}", idx + 1);
                    }
                }
                Err(e) => {
                    eprintln!("factoryd: WAL 第 {} 行损坏或截断({e}), 跳过", idx + 1);
                }
            }
        }
        Ok(snap)
```

- [ ] **Step 4: daemon 的 `snapshot()` 补字段**

`factory/daemon/src/lib.rs` 的 `snapshot()`（521-528 行）返回的 `FactoryStateSnapshot { … }` 字面量加一行 `compaction_id: None,`（始终由 `compact` 生成 ID，运行态快照不带）。

- [ ] **Step 5: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（新增 7 个 core 测试）。

- [ ] **Step 6: 提交**

```bash
git add factory/core/src/wal.rs factory/daemon/src/lib.rs
git commit -m "feat(factory-core): make snapshot compaction crash-safe with a replay marker"
```

---

### Task 3: WAL 写入失败即停

**Files:**
- Modify: `abi/src/lib.rs`（新增 `EIO`）
- Modify: `factory/daemon/src/lib.rs`（字段 `halted` / `exit_on_halt`、`halt` / `is_halted` / `arm_fail_stop`、入口拒绝、`persist_wal`、全部 `persist_wal` 调用点、`record_stage_exit` / `stage_outcome` 及其 4 个调用点）
- Modify: `factory/daemon/src/main.rs`（`arm_fail_stop`、应答后退出）
- Modify: `factory/daemon/src/http.rs`（503 映射、停机检查、应答后退出）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加测试）
- Modify: `factory/daemon/tests/h1_crash_recovery.rs`（追加辅助与测试）

**Interfaces:**
- Consumes: 任务 1 的 `new_service` / `boot` / `call` / `space` / `err_code`（`factory/daemon/tests/h1_persistence_fail_stop.rs`）。
- Produces:
  - `abi::EIO: u16 = 5`。
  - `FactoryService::arm_fail_stop(&mut self)`、`FactoryService::is_halted(&self) -> bool`。
  - `record_stage_exit(&mut self, id: &str, aid: Aid, st: ExitStatus) -> Result<(), String>`；`stage_outcome(&mut self, id: &str, aid: Aid) -> Result<StageOutcome, String>`。
  - 门禁测试 `every_persistence_call_site_handles_its_error`（任务 4 会扩展它）。

- [ ] **Step 1: 加错误码**

`abi/src/lib.rs`：在 `pub const ESRCH: u16 = 3;` 之后加 `pub const EIO: u16 = 5;`。

- [ ] **Step 2: 写失败的测试（进程内）**

在 `factory/daemon/tests/h1_persistence_fail_stop.rs` 末尾追加：

```rust
#[test]
fn wal_write_failure_returns_eio_and_stops_the_service() {
    let dir = tmp("wal-fail");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    // 服务启动后把 WAL 文件换成同名目录：之后的追加必然失败（root 与非 root 都一样）。
    let wal_path = dir.join("factory.state.wal.jsonl");
    assert!(!wal_path.exists(), "启动时还没有 WAL 文件");
    std::fs::create_dir(&wal_path).unwrap();

    let resp = call(&svc, FactoryRequest::SpaceCreate(space("dept-1")));
    assert_eq!(err_code(&resp), abi::EIO, "WAL 写失败必须返回 EIO: {resp:?}");
    assert!(svc.lock().unwrap().is_halted());
    let resp = call(&svc, FactoryRequest::SpaceList);
    assert_eq!(err_code(&resp), abi::EIO, "停机后只读请求也必须被拒: {resp:?}");
}

#[test]
fn every_persistence_call_site_handles_its_error() {
    let src = include_str!("../src/lib.rs");
    assert!(!src.contains("let _ = self.persist_wal"), "WAL 写入错误不得被吞");
    for (name, needle) in [("persist_wal", "self.persist_wal(")] {
        let total = src.matches(needle).count();
        let handled = src.lines().filter(|l| l.contains(needle) && l.contains("if let Err(")).count();
        assert!(total > 0, "{name} 应有调用点");
        assert_eq!(handled, total, "{name} 的每一处调用都必须与 if let Err( 在同一行");
    }
}
```

在 `factory/daemon/tests/h1_crash_recovery.rs` 末尾追加辅助与测试：

```rust
fn space(id: &str) -> factory_core::space::Space {
    factory_core::space::Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: factory_core::space::SpaceKind::Department,
        quota: abi::Quota { tokens: 200_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn err_code(resp: &FactoryResponse) -> u16 {
    match resp {
        FactoryResponse::Err { code, .. } => *code,
        other => panic!("预期 Err，得到 {other:?}"),
    }
}

#[test]
fn wal_write_failure_returns_eio_then_the_process_exits() {
    let dir = tmp("fail-stop");
    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    std::fs::create_dir(dir.join("factory.state.wal.jsonl")).unwrap();

    let resp = call(&dir, FactoryRequest::SpaceCreate(space("dept-1")));
    assert_eq!(err_code(&resp), abi::EIO, "WAL 写失败必须返回 EIO: {resp:?}");
    let status = wait_exit(&mut child, 10);
    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(1), "必须以退出码 1 结束（不是被信号杀死）: {status:?}\n{stderr}");
}
```

- [ ] **Step 3: 运行，确认失败**

Run: `cargo test -p factoryd --offline --test h1_persistence_fail_stop --test h1_crash_recovery`
Expected: FAIL —— 编译错误（`abi::EIO`、`is_halted` 不存在）。

- [ ] **Step 4: 实现停机机制**

`factory/daemon/src/lib.rs`：

结构体 `FactoryService`（316-342 行）加两个字段：

```rust
    /// 已停机的原因；非空时所有请求一律返回 EIO
    halted: Option<String>,
    /// 为真时，退出等待线程在停机后立即结束进程（只有 main.rs 打开）
    exit_on_halt: bool,
```

`with_executor` 结尾的 `Ok(Self { … })` 加 `halted: None, exit_on_halt: false,`。

在 `snapshot()` 之后加入：

```rust
    /// 打开“停机即退出”：退出等待线程没有客户端可答，停机后直接结束进程。
    pub fn arm_fail_stop(&mut self) {
        self.exit_on_halt = true;
    }

    pub fn is_halted(&self) -> bool {
        self.halted.is_some()
    }

    /// 持久化失败后的统一入口：记录原因并拒绝后续所有请求。
    fn halt(&mut self, msg: String) -> String {
        eprintln!("factoryd: {msg}；服务停止接受请求");
        self.halted = Some(msg.clone());
        msg
    }

    fn persist_wal(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        let snap = self.snapshot();
        match self.wal.append(&snap, op) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.halt(format!("WAL 持久化失败: {e}"))),
        }
    }
```

三个入口的第一行分别插入：

```rust
    // handle_uds 函数体第一行
        if let Some(msg) = &self.halted {
            return FactoryResponse::Err { code: abi::EIO, message: format!("服务已停机: {msg}") };
        }

    // handle_http 函数体第一行
        if let Some(msg) = &self.halted {
            return Ok(FactoryResponse::Err { code: abi::EIO, message: format!("服务已停机: {msg}") };
        }

    // authenticate_http 函数体第一行
        if let Some(msg) = &self.halted {
            return Err(format!("服务已停机: {msg}"));
        }
```

（`handle_http` 与 `authenticate_http` 的签名行不动，只在函数体开头插入。）

- [ ] **Step 5: 改全部 `persist_wal` 调用点**

用 `grep -n "self.persist_wal(" factory/daemon/src/lib.rs` 列出全部调用点（基线 20 处），逐处按下表改：

| 位置 | 现状 | 改成 |
|---|---|---|
| `record_stage_exit` | `if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordExit {` … `}` 内 `return FactoryResponse::Err { code: abi::EINVAL, message: msg };` | 见下面 `record_stage_exit` 新实现 |
| `SpaceCreate` / `SpaceArchive` / `AssetRegister` / `AssetPromote` / `TicketOpen` 五处 | `if let Err(msg) = self.persist_wal(&op) { return FactoryResponse::Err { code: abi::EINVAL, message: msg }; }` | 只把 `code: abi::EINVAL` 改成 `code: abi::EIO` |
| 其余 14 处 | `let _ = self.persist_wal(&op);` | `if let Err(msg) = self.persist_wal(&op) { return FactoryResponse::Err { code: abi::EIO, message: msg }; }` |

要求：`if let Err(msg) = self.persist_wal(` 必须与调用在同一行（多行 op 的首行）。

`record_stage_exit` 整个函数（现 470-490 行）替换为：

```rust
    /// 把退出状态记到工单并写 WAL。只认当前阶段的 aid；aid 对不上、状态已终结或已有记录时丢弃。
    /// WAL 写失败返回 `Err`（服务已停机）。
    fn record_stage_exit(&mut self, id: &str, aid: Aid, st: ExitStatus) -> Result<(), String> {
        self.watched.remove(&aid);
        let Some(w) = self.workflows.get(id) else { return Ok(()) };
        let current = match w.status {
            WorkItemStatus::Running { aid: cur } | WorkItemStatus::AwaitingApproval { aid: cur, .. } => cur,
            _ => return Ok(()),
        };
        if current != aid || w.last_exit.is_some_and(|e| e.aid == aid) {
            return Ok(());
        }
        let exit = AgentExit { aid, code: st.code, signal: st.signal, reason: st.reason };
        if let Some(item) = self.workflows.get_mut(id) {
            item.last_exit = Some(exit);
        }
        if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordExit {
            id: id.to_string(),
            exit: Some(exit),
        }) {
            return Err(msg);
        }
        Ok(())
    }
```

`watch_stage_agent` 的线程体里，`Ok(st) => g.record_stage_exit(&id, aid, st),` 这一行替换为：

```rust
                Ok(st) => {
                    let halted = g.record_stage_exit(&id, aid, st).is_err();
                    if halted && g.exit_on_halt {
                        eprintln!("factoryd: 持久化失败，退出等待线程结束进程");
                        std::process::exit(1);
                    }
                }
```

`stage_outcome` 整个函数（现 493-519 行）替换为：

```rust
    /// 当前阶段 Agent 的状态：优先读已记录的退出状态，其次问底座。
    fn stage_outcome(&mut self, id: &str, aid: Aid) -> Result<StageOutcome, String> {
        if let Some(ex) = self.workflows.get(id).and_then(|w| w.last_exit) {
            if ex.aid == aid {
                return Ok(StageOutcome::Exited(ex));
            }
        }
        match self.runtime.info(aid) {
            Ok(info) => match info.state {
                abi::AgentState::Zombie => match info.exit {
                    Some(st) => {
                        self.record_stage_exit(id, aid, st)?;
                        match self.workflows.get(id).and_then(|w| w.last_exit) {
                            Some(ex) if ex.aid == aid => Ok(StageOutcome::Exited(ex)),
                            _ => Ok(StageOutcome::Unknown),
                        }
                    }
                    None => Ok(StageOutcome::Unknown),
                },
                abi::AgentState::Suspended { deep: true } => Ok(StageOutcome::Suspended),
                _ => {
                    self.watch_stage_agent(id, aid);
                    Ok(StageOutcome::Running)
                }
            },
            Err(_) => Ok(StageOutcome::Unknown),
        }
    }
```

`stage_outcome` 的 4 个调用点（`workflow_pause_for_gate` 1240、`workflow_approve_gate` 1318、`workflow_advance` 1434、`workflow_retry_stage` 1548）用同一种改法——在原 `match` 之前取值，原 `match` 的分支体一行不动：

```rust
        let outcome = match self.stage_outcome(id, <原来的 aid 变量>) {
            Ok(o) => o,
            Err(msg) => return FactoryResponse::Err { code: abi::EIO, message: msg },
        };
```

然后把原来的 `match self.stage_outcome(id, aid) {` 改成 `match outcome {`（四个调用点的 aid 变量依次是 `aid`、`aid`、`prev_aid`、`old_aid`；`workflow_approve_gate` 那处是 `let resumed = match self.stage_outcome(id, aid) {`，改成 `let resumed = match outcome {`）。

`workflow_advance` 的产物分支（现 1426-1433 行）不套用上表的通用规则，整段替换为（`record_artifact` 的内存校验错误返回 `EINVAL`，不再丢弃）：

```rust
        if let Some(art) = artifact {
            if let Err(msg) = self.workflows.record_artifact(id, cur_stage, art.clone()) {
                return FactoryResponse::Err { code: abi::EINVAL, message: msg };
            }
            if let Err(msg) = self.persist_wal(&FactoryWalOp::WorkflowRecordArtifact {
                id: id.to_string(),
                stage: cur_stage,
                artifact: art,
            }) {
                return FactoryResponse::Err { code: abi::EIO, message: msg };
            }
        }
```

- [ ] **Step 6: `main.rs` 打开停机即退出并在应答后退出**

`factory/daemon/src/main.rs`：

把 `let svc = svc.with_auth(&actors_path, Some(&tokens_path)).unwrap_or_else(|e| {` 这一行的 `let svc` 改成 `let mut svc`，并在这一句的结尾 `});` 之后加一行 `svc.arm_fail_stop();`。

连接线程里 `let resp = svc.lock().unwrap().handle_uds(caller, req);` 与 `let _ = write_msg(&mut s, &resp);` 两行替换为：

```rust
            let (resp, halted) = {
                let mut g = svc.lock().unwrap();
                let resp = g.handle_uds(caller, req);
                (resp, g.is_halted())
            };
            let _ = write_msg(&mut s, &resp);
            if halted {
                eprintln!("factoryd: 持久化失败，停止服务");
                std::process::exit(1);
            }
```

- [ ] **Step 7: `http.rs` 映射 503、停机检查、应答后退出**

`factory/daemon/src/http.rs`：

`status_for_resp` 的 `match resp {` 后第一个分支加：

```rust
        FactoryResponse::Err { code, .. } if *code == abi::EIO => "503 Service Unavailable",
```

在 `status_for_resp` 之后加：

```rust
/// 停机后结束进程：HTTP 线程已经把 503 应答写回客户端。
fn exit_if_halted<R: RuntimeClient + 'static, E: ToolExecutor + 'static>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
) {
    if svc.lock().unwrap().is_halted() {
        eprintln!("factoryd: 持久化失败，停止服务");
        std::process::exit(1);
    }
}
```

`("GET", "/healthz")` 分支替换为：

```rust
                    ("GET", "/healthz") => {
                        let halted = svc.lock().unwrap().is_halted();
                        if halted {
                            write_http(&mut s, "503 Service Unavailable", "text/plain; charset=utf-8", "halted\n");
                        } else {
                            write_http(&mut s, "200 OK", "text/plain; charset=utf-8", "ok\n");
                        }
                        return;
                    }
```

`("GET", "/metrics")` 分支里的 `Err(msg) =>` 替换为：

```rust
                            Err(msg) => {
                                let halted = g.is_halted();
                                let body = serde_json::json!({ "error": msg }).to_string();
                                drop(g);
                                if halted {
                                    write_http(&mut s, "503 Service Unavailable", "application/json", &body);
                                } else {
                                    write_http(&mut s, "401 Unauthorized", "application/json", &body);
                                }
                                return;
                            }
```

API 分支末尾的 `write_http(&mut s, st, "application/json", &out);` 之后加 `exit_if_halted(&svc);`。

现有测试 `busy_errors_map_to_conflict` 末尾加一行：

```rust
        assert_eq!(status_for_resp(&err(abi::EIO)), "503 Service Unavailable");
```

- [ ] **Step 8: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过。若 `every_persistence_call_site_handles_its_error` 报计数不符，用 `grep -n "self.persist_wal(" factory/daemon/src/lib.rs` 逐处核对，漏改的补上。

- [ ] **Step 9: 提交**

```bash
git add abi/src/lib.rs factory/daemon/src/lib.rs factory/daemon/src/main.rs factory/daemon/src/http.rs \
  factory/daemon/tests/h1_persistence_fail_stop.rs factory/daemon/tests/h1_crash_recovery.rs
git commit -m "feat(factoryd): stop the service when a WAL write fails"
```

---

### Task 4: 审计写入失败即停（含 toolbus 待取队列）

**Files:**
- Modify: `factory/toolbus/src/proxy.rs`（`AUDIT_MEM_CAP`、`pending_audit`、`record`、`drain_new_audit`、`restore_audit`、两处 push、测试）
- Modify: `factory/daemon/src/lib.rs`（`record_audit -> Result`、8 个调用点、Tool Proxy 分支）
- Modify: `factory/daemon/src/http.rs`（API 入口认证失败时若已停机则回 503 并退出）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加测试、扩展门禁测试）
- Modify: `factory/daemon/tests/h1_crash_recovery.rs`（追加测试）

**Interfaces:**
- Consumes: 任务 3 的 `halt` / `is_halted` / `abi::EIO`；`record_audit` 现有 8 个调用点（`handle_uds` 里对端 pid 缺失、pid 冒用、未登记 uid 三处，`authenticate_http` 一处，`handle_as` 拒绝与放行各一处，`GovernanceCheck` 允许与拒绝各一处）。
- Produces:
  - `factory_toolbus::proxy::AUDIT_MEM_CAP: usize = 1000`（pub）。
  - `ToolProxyEngine::drain_new_audit(&mut self) -> Vec<ToolAuditEntry>`、`ToolProxyEngine::restore_audit(&mut self, entries: Vec<ToolAuditEntry>)`。
  - `FactoryService::record_audit(&mut self, rec: GovernanceAudit) -> Result<(), String>`。
  - 门禁测试 `every_persistence_call_site_handles_its_error` 覆盖三个调用族。

- [ ] **Step 1: 写失败的测试**

`factory/toolbus/src/proxy.rs` 的 `mod tests` 末尾追加：

```rust
    #[test]
    fn new_audit_entries_are_queued_and_the_memory_list_is_capped() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);

        // 未授权：每次被拒的调用各产生一条审计
        for _ in 0..3 {
            assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})), abi::EPERM));
        }
        let drained = proxy.drain_new_audit();
        assert_eq!(drained.len(), 3, "三次拒绝应各排进一条待取审计");
        assert!(drained.iter().all(|e| e.deny_reason == "ungranted"));
        assert_eq!(proxy.audit_log.len(), 3, "内存列表保留已取走的条目");
        assert!(proxy.drain_new_audit().is_empty(), "取走后队列清空");

        // 放行的调用同样进待取队列：允许路径的审计不能漏。
        proxy.grant(2, ["kb.docs".to_string()], std::env::temp_dir());
        assert!(matches!(
            invoke(&mut proxy, &reg, 2, "kb.docs", "kb_search", json!({})),
            ToolProxyResponse::Result { ok: true, .. }
        ));
        let allowed = proxy.drain_new_audit();
        assert_eq!(allowed.len(), 1, "放行的调用也要排进待取审计");
        assert!(allowed[0].allowed && allowed[0].deny_reason.is_empty());
        assert_eq!(proxy.audit_log.len(), 4, "内存列表再添一条");

        proxy.restore_audit(drained);
        assert_eq!(proxy.audit_log.len(), 7, "启动恢复的条目追加到内存列表");
        assert!(proxy.drain_new_audit().is_empty(), "恢复的条目不进待取队列");

        // 封顶：再产生 AUDIT_MEM_CAP + 10 条，aid 逐条不同，用来分辨丢的是哪一端。
        // 此前内存列表已有 7 条，所以循环的第 11 条（aid 110）是封顶后的第一条。
        for i in 0..(AUDIT_MEM_CAP + 10) {
            let _ = invoke(&mut proxy, &reg, 100 + i as u32, "kb.docs", "kb_search", json!({}));
        }
        let _ = proxy.drain_new_audit();
        assert_eq!(proxy.audit_log.len(), AUDIT_MEM_CAP, "内存列表封顶");
        assert_eq!(proxy.audit_log[0].aid, 110, "封顶丢最旧的");
        assert_eq!(proxy.audit_log[0].deny_reason, "ungranted");
        assert_eq!(
            proxy.audit_log[AUDIT_MEM_CAP - 1].aid,
            100 + (AUDIT_MEM_CAP + 9) as u32,
            "最新的必须保留"
        );

        // 启动恢复：一次给超过上限的批次，只保留最后 AUDIT_MEM_CAP 条。
        let mut fresh = ToolProxyEngine::new(MockExec);
        let many: Vec<ToolAuditEntry> = (0..(AUDIT_MEM_CAP as u32 + 5))
            .map(|i| ToolAuditEntry {
                aid: i,
                slot: "kb.docs".into(),
                plugin_id: "kb".into(),
                method: "kb_search".into(),
                args_sha256: String::new(),
                allowed: false,
                deny_reason: "ungranted".into(),
                detail: String::new(),
            })
            .collect();
        fresh.restore_audit(many);
        assert_eq!(fresh.audit_log.len(), AUDIT_MEM_CAP, "恢复批次超过上限时截到上限");
        assert_eq!(fresh.audit_log[0].aid, 5, "恢复时丢最旧的");
        assert!(fresh.drain_new_audit().is_empty(), "恢复的条目不进待取队列");
    }
```

`factory/daemon/tests/h1_persistence_fail_stop.rs` 末尾追加：

```rust
#[test]
fn audit_write_failure_returns_eio_and_stops_the_service() {
    let dir = tmp("audit-fail");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    // 服务启动后把审计日志换成同名目录：之后的追加必然失败。
    std::fs::create_dir(dir.join("audit.jsonl")).unwrap();

    let resp = call(&svc, FactoryRequest::SpaceCreate(space("dept-1")));
    assert_eq!(err_code(&resp), abi::EIO, "审计写失败必须返回 EIO: {resp:?}");
    assert!(svc.lock().unwrap().is_halted(), "审计写失败后服务必须停机");
    let resp = call(&svc, FactoryRequest::SpaceList);
    assert_eq!(err_code(&resp), abi::EIO, "停机后只读请求也必须被拒: {resp:?}");
}
```

并把任务 3 的 `every_persistence_call_site_handles_its_error` 里的循环改为（加两个调用族，并把“吞错”断言扩到审计）：

```rust
    assert!(!src.contains("let _ = self.audit_log.append"), "审计写入错误不得被吞");
    for (name, needle) in [
        ("persist_wal", "self.persist_wal("),
        ("record_audit", "self.record_audit("),
        ("audit_log.append", "self.audit_log.append("),
    ] {
```

`factory/daemon/tests/h1_crash_recovery.rs` 末尾追加：

```rust
#[test]
fn audit_write_failure_returns_eio_then_the_process_exits() {
    let dir = tmp("audit-fail-stop");
    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    std::fs::create_dir(dir.join("audit.jsonl")).unwrap();

    let resp = call(&dir, FactoryRequest::SpaceCreate(space("dept-1")));
    assert_eq!(err_code(&resp), abi::EIO, "审计写失败必须返回 EIO: {resp:?}");
    let status = wait_exit(&mut child, 10);
    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(1), "必须以退出码 1 结束: {status:?}\n{stderr}");
    assert!(stderr.contains("未落盘记录"), "退出前应把没写进去的审计记录打印到 stderr: {stderr}");
}
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factory-toolbus --offline proxy::tests::new_audit_entries_are_queued_and_the_memory_list_is_capped` 与 `cargo test -p factoryd --offline --test h1_persistence_fail_stop --test h1_crash_recovery`
Expected: FAIL —— 编译错误（`AUDIT_MEM_CAP`、`drain_new_audit`、`restore_audit` 不存在；门禁测试计数为 0）。

- [ ] **Step 3: 实现 toolbus 待取队列与封顶**

`factory/toolbus/src/proxy.rs`：

在 `pub struct ToolAuditEntry { … }` 之后加：

```rust
/// 内存审计列表的条数上限；超出丢最旧的。
pub const AUDIT_MEM_CAP: usize = 1000;
```

`ToolProxyEngine` 结构体加字段 `pending_audit: Vec<ToolAuditEntry>,`（带注释 `/// handle 之后尚未被调用方取走的审计条目`）；`new` 里加 `pending_audit: Vec::new(),`。

在 `new` 之后加三个方法：

```rust
    /// 记一条审计：进内存列表（封顶）并排进待取队列。
    fn record(&mut self, entry: ToolAuditEntry) {
        self.audit_log.push(entry.clone());
        if self.audit_log.len() > AUDIT_MEM_CAP {
            let excess = self.audit_log.len() - AUDIT_MEM_CAP;
            self.audit_log.drain(..excess);
        }
        self.pending_audit.push(entry);
    }

    /// 取走自上次调用以来 `handle` 新增的审计条目。
    pub fn drain_new_audit(&mut self) -> Vec<ToolAuditEntry> {
        std::mem::take(&mut self.pending_audit)
    }

    /// 启动时把磁盘日志尾部的条目装回内存列表；不进待取队列。
    pub fn restore_audit(&mut self, entries: Vec<ToolAuditEntry>) {
        let skip = entries.len().saturating_sub(AUDIT_MEM_CAP);
        self.audit_log.extend(entries.into_iter().skip(skip));
    }
```

把两处 `self.audit_log.push(ToolAuditEntry {`（约 384、589 行）改成 `self.record(ToolAuditEntry {`（参数与结尾的 `});` 不变）。

- [ ] **Step 4: daemon 的 `record_audit` 返回 `Result` 并改 8 个调用点**

`factory/daemon/src/lib.rs`：

```rust
    fn record_audit(&mut self, rec: GovernanceAudit) -> Result<(), String> {
        if let Err(e) = self.audit_log.append("governance", &rec) {
            let unpersisted = serde_json::to_string(&rec).unwrap_or_default();
            return Err(self.halt(format!("审计写入失败: {e}；未落盘记录: {unpersisted}")));
        }
        self.audits.push(rec);
        Ok(())
    }
```

8 个调用点逐处改写（错误变量统一叫 `e`，避免遮蔽外层的 `msg`）。每处 `if let Err(e) = self.record_audit(` 都在同一行。

`handle_uds` 对端 pid 缺失（现 553-566 行）整段替换为：

```rust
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
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            };
```

`handle_uds` pid 冒用（现 567-578 行）整段替换为：

```rust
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
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            }
```

`handle_uds` 未登记 uid（现 584-593 行）里的 `self.record_audit(GovernanceAudit { … });` 替换为：

```rust
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: format!("uid:{}", caller.uid),
                    actor_role: None,
                    action,
                    target,
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return FactoryResponse::Err { code: abi::EIO, message: e };
                }
```

（后面的 `FactoryResponse::Err { code: abi::EPERM, message: msg }` 不动。）

`authenticate_http` 认证失败（现 621-629 行）整段替换为：

```rust
                let msg = "缺少或无效的 Bearer 令牌".to_string();
                if let Err(e) = self.record_audit(GovernanceAudit {
                    actor: "http-anon".into(),
                    actor_role: None,
                    action: Action::MetricsRead,
                    target: "http:auth".into(),
                    allowed: false,
                    reason: msg.clone(),
                }) {
                    return Err(e);
                }
                Err(msg)
```

`handle_as` 拒绝分支（现 638-647 行）整段替换为：

```rust
            if let Err(msg) = authorize(role, action) {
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
                return FactoryResponse::Err { code: abi::EPERM, message: msg };
            }
```

`handle_as` 放行（现 648-655 行）整段替换为：

```rust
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
```

`GovernanceCheck` 分支（现 849-874 行）整段替换为：

```rust
            FactoryRequest::GovernanceCheck { actor, actor_role, action, target } => {
                match authorize(actor_role, action) {
                    Ok(()) => {
                        if let Err(e) = self.record_audit(GovernanceAudit {
                            actor,
                            actor_role: Some(actor_role),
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
                            actor,
                            actor_role: Some(actor_role),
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

Tool Proxy 分支（现约 840-847 行）整体替换为：

```rust
            FactoryRequest::ToolProxy(preq) => {
                let resp = self.proxy.handle(&self.tools, preq);
                for entry in self.proxy.drain_new_audit() {
                    if let Err(e) = self.audit_log.append("tool_proxy", &entry) {
                        let unpersisted = serde_json::to_string(&entry).unwrap_or_default();
                        let msg = self.halt(format!("审计写入失败: {e}；未落盘记录: {unpersisted}"));
                        return FactoryResponse::Err { code: abi::EIO, message: msg };
                    }
                }
                FactoryResponse::ToolProxy(resp)
            }
```

（原来基于 `before = self.proxy.audit_log.len()` 的切片追加逻辑随之删除。）

`factory/daemon/src/http.rs`：API 分支里 `handle_http` 返回 `Err(msg)` 的那一处（`Ok(r) => match svc.lock().unwrap().handle_http(authorization.as_deref(), r) { … }`）整段替换为下面这段。认证失败时 `authenticate_http` 里的审计可能写失败并停机，这时必须回 503（规格 §3.1、§3.2），写完响应后退出；未停机仍是 401。注意不能在这个分支里再次 `svc.lock()`：`match` 被匹配表达式里的锁守卫要到 `match` 结束才释放，所以先把守卫绑定成具名变量、用完显式 `drop`。

```rust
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
```

同时把 `handle_http` 的文档注释里"认证失败返回 `Err`，由调用方映射为 401。"改为"认证失败返回 `Err`，由调用方映射为 401（审计写失败导致停机时为 503）。"

- [ ] **Step 5: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（toolbus 新增 1、进程内新增 1、真实进程新增 1）。

- [ ] **Step 6: 提交**

```bash
git add factory/toolbus/src/proxy.rs factory/daemon/src/lib.rs factory/daemon/src/http.rs \
  factory/daemon/tests/h1_persistence_fail_stop.rs factory/daemon/tests/h1_crash_recovery.rs
git commit -m "feat(factoryd): stop the service when an audit write fails"
```

---

### Task 5: 工具授权持久化

**Files:**
- Modify: `factory/core/src/wal.rs`（`ToolGrantRecord`、快照字段、两条 op、`apply`、测试）
- Modify: `factory/daemon/src/lib.rs`（导入、`grant_tools` / `revoke_tools`、`dispatch_task`、三处撤销、`snapshot()`、`with_executor` 恢复）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加测试）

**Interfaces:**
- Consumes: 任务 1 的 `load -> Result`；任务 3 的 `persist_wal -> Result<(), String>` 与 `EIO`。
- Produces:
  - `factory_core::wal::ToolGrantRecord { slots: Vec<String>, workspace: PathBuf }`（`Serialize, Deserialize, Clone, Debug, PartialEq, Eq`）。
  - `FactoryStateSnapshot.tool_grants: BTreeMap<abi::Aid, ToolGrantRecord>`（`#[serde(default)]`）。
  - `FactoryWalOp::ToolGrant { aid: Aid, slots: Vec<String>, workspace: PathBuf }`、`FactoryWalOp::ToolRevoke { aid: Aid }`。
  - `FactoryService::grant_tools(&mut self, aid: Aid, slots: Vec<String>, workspace: PathBuf) -> Result<(), String>`、`FactoryService::revoke_tools(&mut self, aid: Aid) -> Result<(), String>`（先落 WAL，再改内存）。

- [ ] **Step 1: 写失败的测试**

`factory/core/src/wal.rs` 的 `mod tests` 末尾追加：

```rust
    #[test]
    fn tool_grant_records_replay_and_are_validated() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let state = FactoryStateSnapshot::default();

        wal.append(&state, &FactoryWalOp::ToolGrant { aid: 7, slots: vec!["kb.docs".into()], workspace: PathBuf::from("/w/7") }).unwrap();
        wal.append(&state, &FactoryWalOp::ToolGrant { aid: 8, slots: vec![], workspace: PathBuf::from("/w/8") }).unwrap();
        wal.append(&state, &FactoryWalOp::ToolRevoke { aid: 7 }).unwrap();
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().unwrap();
        assert!(recovered.tool_grants.get(&7).is_none(), "撤销后不得残留");
        assert_eq!(recovered.tool_grants.get(&8).unwrap().workspace, PathBuf::from("/w/8"));

        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&FactoryWalOp::ToolGrant { aid: 0, slots: vec![], workspace: PathBuf::from("/w") }).is_err());
        assert!(snap.apply(&FactoryWalOp::ToolGrant { aid: 1, slots: vec!["".into()], workspace: PathBuf::from("/w") }).is_err());
        assert!(snap.apply(&FactoryWalOp::ToolGrant { aid: 1, slots: vec![], workspace: PathBuf::from("relative") }).is_err());
        assert!(snap.tool_grants.is_empty(), "被拒绝的授权不得进入状态");

        // 旧快照（没有 tool_grants / compaction_id）必须可读：写到一个没有 WAL 的新路径上，
        // 否则上面留下的 WAL 会被重放进来。
        let mut v = serde_json::to_value(FactoryStateSnapshot::default()).unwrap();
        v.as_object_mut().unwrap().remove("tool_grants");
        v.as_object_mut().unwrap().remove("compaction_id");
        let old_path = dir.join("old.state.json");
        std::fs::write(&old_path, v.to_string()).unwrap();
        let old = FactoryWal::new(old_path, 100).load().expect("旧快照必须可读");
        assert!(old.tool_grants.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
```

`factory/daemon/tests/h1_persistence_fail_stop.rs`：顶部 `use` 区加 `use factory_core::roles::RoleKind;`、`use factory_core::workflow::WorkItemStatus;`，末尾追加：

```rust
fn workflow_create(id: &str, ws: &Path) -> FactoryRequest {
    FactoryRequest::WorkflowCreate {
        id: id.into(),
        space_id: "dept-1".into(),
        title: "t".into(),
        description: "d".into(),
        workspace: ws.to_string_lossy().into_owned(),
        line: None,
    }
}

fn running_aid(resp: FactoryResponse) -> u32 {
    match resp {
        FactoryResponse::Workflow(item) => match item.status {
            WorkItemStatus::Running { aid } => aid,
            other => panic!("预期 Running，得到 {other:?}"),
        },
        other => panic!("预期 Workflow，得到 {other:?}"),
    }
}

#[test]
fn tool_grants_survive_restart_only_for_the_current_stage_agent() {
    let dir = tmp("grants");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let aid = running_aid(call(&svc, workflow_create("wf-1", &ws)));
    assert_eq!(aid, 1);
    assert!(svc.lock().unwrap().proxy.grants.contains_key(&aid));
    drop(svc);

    // 重启：在跑阶段的授权必须恢复
    let svc = boot(&dir, &rt);
    assert!(svc.lock().unwrap().proxy.grants.contains_key(&aid), "在跑阶段的授权必须恢复");
    assert_eq!(svc.lock().unwrap().proxy.grants.len(), 1, "不应恢复其他 aid");

    // 让阶段 Agent 正常退出，再推进到下一阶段：旧 aid 撤销、新 aid 授权。
    // 重启后的服务没有等待线程，退出状态由 stage_outcome 的 Zombie 分支写回。
    rt.exit(aid, 0);
    let next = running_aid(call(&svc, FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None }));
    assert_eq!(next, 2, "共享底座替身的新 spawn 拿到新的 aid");
    assert!(!svc.lock().unwrap().proxy.grants.contains_key(&aid), "旧 aid 的授权必须撤销");
    assert!(svc.lock().unwrap().proxy.grants.contains_key(&next));
    drop(svc);

    // 再重启：只有新阶段 aid 的授权还在
    let svc = boot(&dir, &rt);
    assert!(!svc.lock().unwrap().proxy.grants.contains_key(&aid));
    assert!(svc.lock().unwrap().proxy.grants.contains_key(&next), "新阶段 aid 的授权必须恢复");
    assert_eq!(svc.lock().unwrap().proxy.grants.len(), 1);
}

#[test]
fn direct_dispatch_grants_are_not_restored() {
    let dir = tmp("grants-direct");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let resp = call(
        &svc,
        FactoryRequest::DispatchTask {
            space_id: "dept-1".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "p".into(),
            extra_quota: None,
            line: None,
        },
    );
    let aid = match resp {
        FactoryResponse::Dispatched { aid, .. } => aid,
        other => panic!("预期 Dispatched，得到 {other:?}"),
    };
    assert!(svc.lock().unwrap().proxy.grants.contains_key(&aid));
    drop(svc);

    let svc = boot(&dir, &rt);
    assert!(svc.lock().unwrap().proxy.grants.is_empty(), "不经工单的授权重启后作废");
}
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factory-core --offline wal::tests::tool_grant_records_replay_and_are_validated` 与 `cargo test -p factoryd --offline --test h1_persistence_fail_stop`
Expected: FAIL —— 编译错误（`ToolGrant`、`tool_grants` 不存在）。

- [ ] **Step 3: core 加授权记录、两条 op 与校验**

`factory/core/src/wal.rs`：

顶部 `use` 区加 `use abi::Aid;`、`use std::collections::BTreeMap;`。在 `FactoryStateSnapshot` 之前加：

```rust
/// 一条工具授权的持久化形态。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolGrantRecord {
    pub slots: Vec<String>,
    pub workspace: PathBuf,
}
```

`FactoryStateSnapshot` 加字段（放在 `compaction_id` 之前）：

```rust
    /// 各 aid 的工具授权；旧快照没有这个字段。
    #[serde(default)]
    pub tool_grants: BTreeMap<Aid, ToolGrantRecord>,
```

`FactoryWalOp` 末尾（`TicketClose { id: String },` 之后）加：

```rust
    /// 授予 aid 工具槽位（slots 为空表示该 aid 不被授予任何槽位）
    ToolGrant { aid: Aid, slots: Vec<String>, workspace: PathBuf },
    /// 撤销 aid 的全部工具授权
    ToolRevoke { aid: Aid },
```

`apply` 的 `match` 末尾（`TicketClose` 分支之后）加：

```rust
            FactoryWalOp::ToolGrant { aid, slots, workspace } => {
                if *aid == 0 {
                    return Err("工具授权的 aid 不能为 0".into());
                }
                if slots.iter().any(|s| s.is_empty()) {
                    return Err(format!("工具授权 aid={aid} 含空槽位"));
                }
                if !workspace.is_absolute() {
                    return Err(format!("工具授权 aid={aid} 的 workspace 不是绝对路径: {}", workspace.display()));
                }
                self.tool_grants
                    .insert(*aid, ToolGrantRecord { slots: slots.clone(), workspace: workspace.clone() });
            }
            FactoryWalOp::ToolRevoke { aid } => {
                self.tool_grants.remove(aid);
            }
```

- [ ] **Step 4: daemon 落盘授权并在启动时恢复**

`factory/daemon/src/lib.rs`：

导入行改为 `use factory_core::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp, ToolGrantRecord};`。

在 `persist_wal` 之后加：

```rust
    /// 授予工具槽位：先落 WAL，再改内存。
    fn grant_tools(&mut self, aid: Aid, slots: Vec<String>, workspace: PathBuf) -> Result<(), String> {
        if let Err(msg) = self.persist_wal(&FactoryWalOp::ToolGrant { aid, slots: slots.clone(), workspace: workspace.clone() }) {
            return Err(msg);
        }
        self.proxy.grant(aid, slots, workspace);
        Ok(())
    }

    /// 撤销工具槽位：先落 WAL，再改内存。
    fn revoke_tools(&mut self, aid: Aid) -> Result<(), String> {
        if let Err(msg) = self.persist_wal(&FactoryWalOp::ToolRevoke { aid }) {
            return Err(msg);
        }
        self.proxy.revoke(aid);
        Ok(())
    }
```

`snapshot()` 的 `FactoryStateSnapshot { … }` 加：

```rust
            tool_grants: self
                .proxy
                .grants
                .iter()
                .map(|(aid, g)| {
                    (*aid, ToolGrantRecord { slots: g.slots.iter().cloned().collect(), workspace: g.workspace.clone() })
                })
                .collect(),
```

`dispatch_task`：在 `let workspace_canon = …`（`validate_workspace` 的结果）之后、构造 `AgentSpec` 之前插入

```rust
        if workspace_canon.to_str().is_none() {
            return FactoryResponse::Err { code: abi::EINVAL, message: "workspace 路径不是合法 UTF-8".into() };
        }
```

并把 `Ok(aid) => { self.proxy.grant(aid, resolved_slots, workspace_canon); FactoryResponse::Dispatched { … } }` 改为：

```rust
            Ok(aid) => {
                if let Err(msg) = self.grant_tools(aid, resolved_slots, workspace_canon) {
                    return FactoryResponse::Err { code: abi::EIO, message: msg };
                }
                FactoryResponse::Dispatched { aid, effective_quota, resolved_tools }
            }
```

三处 `self.proxy.revoke(aid);`（`workflow_reject_gate`、`workflow_retry_stage`、`advance_to_next`）各自替换为：

```rust
        if let Err(msg) = self.revoke_tools(aid) {
            return FactoryResponse::Err { code: abi::EIO, message: msg };
        }
```

（`workflow_retry_stage` 里是 `self.proxy.revoke(old_aid);`，变量名保持 `old_aid`。）

`with_executor`：把 `proxy: ToolProxyEngine::new(executor),` 这一行删掉，在 `let tools = ToolRegistry::load_dir(&tools_dir).unwrap_or_default();` 之后加：

```rust
        // 恢复工具授权：只认工单——当前阶段 Agent 仍在 Running / AwaitingApproval 且没有已记录的退出。
        // 直接 DispatchTask 的授权与孤儿授权一律作废。
        let live_aids: BTreeSet<Aid> = recovered
            .workflows
            .list()
            .into_iter()
            .filter_map(|w| match w.status {
                WorkItemStatus::Running { aid } => Some(aid),
                WorkItemStatus::AwaitingApproval { aid, .. } if !w.last_exit.is_some_and(|e| e.aid == aid) => {
                    Some(aid)
                }
                _ => None,
            })
            .collect();
        let mut proxy = ToolProxyEngine::new(executor);
        for (aid, rec) in recovered.tool_grants {
            if live_aids.contains(&aid) {
                proxy.grant(aid, rec.slots, rec.workspace);
            }
        }
```

并在 `Ok(Self { … })` 里写 `proxy,`（替换原来的 `proxy: ToolProxyEngine::new(executor),`）。

- [ ] **Step 5: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（core 新增 1、进程内新增 2）。

- [ ] **Step 6: 提交**

```bash
git add factory/core/src/wal.rs factory/daemon/src/lib.rs factory/daemon/tests/h1_persistence_fail_stop.rs
git commit -m "feat(factory): persist tool grants in the WAL and restore them on start"
```

---

### Task 6: 审计列表重启重载与内存封顶

**Files:**
- Modify: `factory/core/src/audit.rs`（`read_tail -> io::Result`、按字节读、测试）
- Modify: `factory/daemon/src/lib.rs`（常量、启动重载、`record_audit` 封顶）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加测试）

**Interfaces:**
- Consumes: 任务 4 的 `AUDIT_MEM_CAP`、`ToolProxyEngine::restore_audit`、`record_audit -> Result`。
- Produces: `RotatingAuditLog::read_tail(&self, max_lines: usize) -> std::io::Result<Vec<String>>`（文件不存在 → `Ok(vec![])`；其他读错误 → `Err`）；daemon 常量 `AUDIT_TAIL_LINES: usize = 2 * AUDIT_MEM_CAP`；`FactoryService::audits` 启动时从磁盘尾部填充并封顶。

- [ ] **Step 1: 写失败的测试**

`factory/core/src/audit.rs`：现有测试 `audit_log_persists_with_0600_and_rotates` 里的 `log.read_tail(5)` 改成 `log.read_tail(5).unwrap()`，并追加：

```rust
    #[test]
    fn read_tail_reports_unreadable_files_and_tolerates_torn_utf8() {
        let dir = std::env::temp_dir().join(format!("rongos-audit-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let log = RotatingAuditLog::new(path.clone(), 1024);
        assert!(log.read_tail(10).unwrap().is_empty(), "文件不存在视为空");

        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, b"{\"ok\":1}\n").unwrap();
        assert_eq!(log.read_tail(10).unwrap(), vec!["{\"ok\":1}".to_string()], "结尾的换行不产生空行");

        std::fs::write(&path, b"{\"ok\":1}\n{\"ok\":2}\n").unwrap();
        assert_eq!(log.read_tail(1).unwrap(), vec!["{\"ok\":2}".to_string()], "超出 max_lines 时保留最后几行");

        std::fs::write(&path, b"{\"ok\":1}\n{\"torn\":\"\xe4\xbd").unwrap();
        let tail = log.read_tail(10).expect("半行里的多字节字符不得让整个文件读不出");
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0], "{\"ok\":1}");

        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(log.read_tail(10).is_err(), "存在但读不出必须返回 Err");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

`factory/daemon/tests/h1_persistence_fail_stop.rs`：顶部 `use` 区加 `use factory_core::governance::{Action, ActorRole};`、`use factory_toolbus::proxy::AUDIT_MEM_CAP;`，末尾追加：

```rust
fn audits(resp: FactoryResponse) -> Vec<factory_core::governance::GovernanceAudit> {
    match resp {
        FactoryResponse::Audits(v) => v,
        other => panic!("预期 Audits，得到 {other:?}"),
    }
}

#[test]
fn governance_audit_list_is_reloaded_from_disk() {
    let dir = tmp("audit-reload");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let before = audits(call(&svc, FactoryRequest::AuditList));
    assert!(!before.is_empty(), "建空间应落一条 allow 审计");
    drop(svc);

    let svc = boot(&dir, &rt);
    let after = audits(call(&svc, FactoryRequest::AuditList));
    assert_eq!(after.len(), before.len() + 1, "重载的条目 + 本次 AuditList 自己的一条");
    assert_eq!(&after[..before.len()], &before[..], "重启后审计列表必须从 audit.jsonl 重载");
}

#[test]
fn audit_list_is_capped_at_the_memory_limit() {
    let dir = tmp("audit-cap");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    for i in 0..(AUDIT_MEM_CAP + 5) {
        let resp = call(
            &svc,
            FactoryRequest::GovernanceCheck {
                actor: "a".into(),
                actor_role: ActorRole::Admin,
                action: Action::SpaceManage,
                target: format!("space:{i}"),
            },
        );
        assert!(matches!(resp, FactoryResponse::Ok));
    }
    let list = audits(call(&svc, FactoryRequest::AuditList));
    assert_eq!(list.len(), AUDIT_MEM_CAP, "内存列表不得超过上限");
    assert_eq!(list.last().unwrap().target, "metrics", "最新一条在末尾");
    drop(svc);

    let svc = boot(&dir, &rt);
    let reloaded = audits(call(&svc, FactoryRequest::AuditList));
    assert_eq!(reloaded.len(), AUDIT_MEM_CAP, "重载后同样封顶");
}

#[test]
fn unreadable_audit_log_makes_construction_fail() {
    let dir = tmp("audit-unreadable");
    std::fs::create_dir(dir.join("audit.jsonl")).unwrap();
    let err = new_service(&dir, &SharedRuntime::default()).err().expect("审计日志读不出必须让构造失败");
    assert!(err.contains("audit.jsonl"), "错误文本应带路径: {err}");
}

/// 磁盘上的 tool_proxy 记录在重启后回到内存列表；类型未知的行和坏行被跳过，不影响治理审计。
/// 记录按落盘格式手写，字段改名会让这条测试失败。
#[test]
fn tool_proxy_audit_entries_are_reloaded_from_disk() {
    let dir = tmp("audit-tool-reload");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    drop(svc);

    let path = dir.join("audit.jsonl");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(concat!(
        r#"{"ts_ms":1,"kind":"tool_proxy","record":{"aid":7,"slot":"kb.docs","plugin_id":"kb-docs","method":"read","#,
        r#""args_sha256":"abababababababababababababababababababababababababababababababab","allowed":false,"#,
        r#""deny_reason":"未获授权槽位","detail":""}}"#,
        "\n",
        r#"{"ts_ms":2,"kind":"future_kind","record":{}}"#,
        "\n",
        "not json\n",
    ));
    std::fs::write(&path, text).unwrap();

    let expected = factory_toolbus::proxy::ToolAuditEntry {
        aid: 7,
        slot: "kb.docs".into(),
        plugin_id: "kb-docs".into(),
        method: "read".into(),
        args_sha256: "ab".repeat(32),
        allowed: false,
        deny_reason: "未获授权槽位".into(),
        detail: String::new(),
    };
    let svc = boot(&dir, &rt);
    let tool = svc.lock().unwrap().proxy.audit_log.clone();
    assert_eq!(tool, vec![expected], "tool_proxy 记录必须从磁盘重载");
    let gov = audits(call(&svc, FactoryRequest::AuditList));
    assert_eq!(gov.len(), 2, "治理审计不受影响（建空间 1 条 + 本次 AuditList 1 条）");
}
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factory-core --offline audit::tests` 与 `cargo test -p factoryd --offline --test h1_persistence_fail_stop`
Expected: FAIL —— `governance_audit_list_is_reloaded_from_disk` 断言失败（重载后只有 1 条）；`unreadable_audit_log_makes_construction_fail` 失败（构造成功）。

- [ ] **Step 3: core 的 `read_tail` 返回 `io::Result` 并按字节读**

`factory/core/src/audit.rs`：把 `pub fn read_tail(&self, max_lines: usize) -> Vec<String> { … }` 整体替换为：

```rust
    /// 读回文件最后 `max_lines` 行（由旧到新）。文件不存在视为空；其他读错误返回 `Err`。
    /// 按字节读并逐行 lossy 解码：半行里的多字节字符不会让整个文件读不出。
    /// 空行不计入（文件以换行结尾时切出来的最后一段是空的）。
    pub fn read_tail(&self, max_lines: usize) -> std::io::Result<Vec<String>> {
        let _g = self.lock.lock().unwrap();
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut lines: Vec<String> = bytes
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect();
        if lines.len() > max_lines {
            lines.drain(..lines.len() - max_lines);
        }
        Ok(lines)
    }
```

- [ ] **Step 4: daemon 启动重载与封顶**

`factory/daemon/src/lib.rs`：

导入行 `use factory_toolbus::proxy::{LocalToolExecutor, ToolExecutor, ToolProxyEngine};` 改为 `use factory_toolbus::proxy::{LocalToolExecutor, ToolAuditEntry, ToolExecutor, ToolProxyEngine, AUDIT_MEM_CAP};`。

在文件顶部的常量区加：

```rust
/// 启动时从审计日志尾部读回的最大行数。
const AUDIT_TAIL_LINES: usize = 2 * AUDIT_MEM_CAP;
```

在 `with_executor` 里，把 `let audit_log = RotatingAuditLog::new(audit_path, DEFAULT_AUDIT_MAX_BYTES);` 之后的内容调整为：先读盘解析，再构造 `proxy`（任务 5 的授权恢复代码在它之前，位置不动），把 `audits: Vec::new(),` 改成 `audits: gov,`：

```rust
        let audit_log = RotatingAuditLog::new(audit_path, DEFAULT_AUDIT_MAX_BYTES);
        let lines = audit_log
            .read_tail(AUDIT_TAIL_LINES)
            .map_err(|e| format!("读取审计日志 {} 失败: {e}", audit_log.path().display()))?;
        let (mut gov, mut tool) = (Vec::new(), Vec::new());
        let mut skipped = 0usize;
        for line in lines {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
                skipped += 1;
                continue;
            };
            let kind = v.get("kind").and_then(|k| k.as_str());
            let record = v.get("record").cloned().unwrap_or(serde_json::Value::Null);
            match kind {
                Some("governance") => match serde_json::from_value::<GovernanceAudit>(record) {
                    Ok(r) => gov.push(r),
                    Err(_) => skipped += 1,
                },
                Some("tool_proxy") => match serde_json::from_value::<ToolAuditEntry>(record) {
                    Ok(r) => tool.push(r),
                    Err(_) => skipped += 1,
                },
                // 类型未知（改名、新增或别的写入方）：进不了内存列表，但要计数，不能悄悄丢。
                _ => skipped += 1,
            }
        }
        if skipped > 0 {
            eprintln!("factoryd: 审计日志有 {skipped} 行无法解析或类型未知，已跳过");
        }
        keep_last(&mut gov, AUDIT_MEM_CAP);
```

任务 5 建的 `let mut proxy = ToolProxyEngine::new(executor);` 之后加一行 `proxy.restore_audit(tool);`。

`record_audit` 里 `self.audits.push(rec);` 之后加 `keep_last(&mut self.audits, AUDIT_MEM_CAP);`。

在 `with_executor` 所在的 `impl` 块之外（文件底部或 `snapshot()` 之前）加自由函数：

```rust
/// 保留最后 `cap` 条（由旧到新）。
fn keep_last<T>(v: &mut Vec<T>, cap: usize) {
    if v.len() > cap {
        v.drain(..v.len() - cap);
    }
}
```

- [ ] **Step 5: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（core 新增 1、进程内新增 4）。

- [ ] **Step 6: 提交**

```bash
git add factory/core/src/audit.rs factory/daemon/src/lib.rs factory/daemon/tests/h1_persistence_fail_stop.rs
git commit -m "feat(factoryd): reload audit lists from disk and cap them in memory"
```

---

### Task 7: 重启后重接阶段退出等待线程

**Files:**
- Modify: `factory/daemon/src/lib.rs`（`resume_watchers`）
- Modify: `factory/daemon/src/main.rs`（`attach_watcher` 之后调用）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加测试）

**Interfaces:**
- Consumes: 任务 1 的 `boot` / `call`；任务 5 的 `workflow_create` / `running_aid` 辅助（`factory/daemon/tests/h1_persistence_fail_stop.rs`）。
- Produces: `FactoryService::resume_watchers(&mut self)`。

- [ ] **Step 1: 写失败的测试**

`factory/daemon/tests/h1_persistence_fail_stop.rs`：顶部 `use` 区加 `use std::time::Duration;`，末尾追加：

```rust
#[test]
fn watchers_are_re_attached_after_restart() {
    let dir = tmp("watchers");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let aid = running_aid(call(&svc, workflow_create("wf-1", &ws)));
    drop(svc); // 模拟重启：旧服务连同它的等待线程一起消失

    let svc = boot(&dir, &rt);
    svc.lock().unwrap().resume_watchers();
    rt.exit(aid, 0); // 唤醒两个等待线程：旧服务的升级弱引用失败后直接返回，新服务的写回工单

    let mut recorded = false;
    for _ in 0..40 {
        if svc.lock().unwrap().workflows.get("wf-1").and_then(|w| w.last_exit).is_some_and(|e| e.aid == aid) {
            recorded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(recorded, "重启后阶段 Agent 退出必须被重新接上的等待线程记录");
    drop(svc);

    let svc = boot(&dir, &rt);
    assert_eq!(
        svc.lock().unwrap().workflows.get("wf-1").unwrap().last_exit.map(|e| e.aid),
        Some(aid),
        "退出记录必须落盘"
    );
}
```

- [ ] **Step 2: 运行，确认失败**

Run: `cargo test -p factoryd --offline --test h1_persistence_fail_stop watchers_are_re_attached_after_restart`
Expected: FAIL —— 编译错误（`resume_watchers` 不存在）。

- [ ] **Step 3: 抽出 `live_stage_aids`，实现 `resume_watchers`，并在 `main.rs` 调用**

`factory/daemon/src/lib.rs`：在 `impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E>` 块**之前**加自由函数（`WorkflowStore`、`BTreeSet`、`Aid`、`WorkItemStatus` 都已导入）：

```rust
/// 仍在跑的阶段 Agent：状态为 `Running`，或 `AwaitingApproval` 且没有记录过该 aid 的退出。
/// 授权恢复（`with_executor`）与等待线程重接（`resume_watchers`）共用这一条判定。
fn live_stage_aids(workflows: &WorkflowStore) -> BTreeSet<Aid> {
    workflows
        .list()
        .into_iter()
        .filter_map(|w| match w.status {
            WorkItemStatus::Running { aid } => Some(aid),
            WorkItemStatus::AwaitingApproval { aid, .. } if !w.last_exit.is_some_and(|e| e.aid == aid) => {
                Some(aid)
            }
            _ => None,
        })
        .collect()
}
```

把 `with_executor` 里从 `let live_aids: BTreeSet<Aid> = recovered` 到 `.collect();` 的整段计算（任务 5 建的）替换为一行：

```rust
        let live_aids = live_stage_aids(&recovered.workflows);
```

在 `watch_stage_agent` 之后加：

```rust
    /// 重启后给仍在跑的阶段 Agent 重新起退出等待线程。
    /// 判定与授权恢复共用 `live_stage_aids`；`watched` 集合保证不重复挂。
    pub fn resume_watchers(&mut self) {
        let live = live_stage_aids(&self.workflows);
        let pending: Vec<(String, Aid)> = self
            .workflows
            .list()
            .into_iter()
            .filter_map(|w| {
                let aid = match w.status {
                    WorkItemStatus::Running { aid } | WorkItemStatus::AwaitingApproval { aid, .. } => aid,
                    _ => return None,
                };
                live.contains(&aid).then(|| (w.id.clone(), aid))
            })
            .collect();
        for (id, aid) in pending {
            self.watch_stage_agent(&id, aid);
        }
    }
```

`factory/daemon/src/main.rs`：把 `svc.lock().unwrap().attach_watcher(&svc);` 替换为：

```rust
    {
        let mut g = svc.lock().unwrap();
        g.attach_watcher(&svc);
        g.resume_watchers();
    }
```

- [ ] **Step 4: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过（进程内新增 1）。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/lib.rs factory/daemon/src/main.rs factory/daemon/tests/h1_persistence_fail_stop.rs
git commit -m "feat(factoryd): re-attach stage exit watchers after restart"
```

---

### Task 8: 真实 `kill -9` 恢复测试

**Files:**
- Modify: `factory/daemon/tests/h1_crash_recovery.rs`（agentd 替身、工具插件、两个场景）

**Interfaces:**
- Consumes: 任务 1 的 `tmp` / `spawn_factoryd` / `wait_ready` / `call` / `wait_exit` / `stderr_of`；任务 3 的 `space` / `err_code`；任务 5–7 的授权恢复与 `resume_watchers`（`main.rs` 启动时自动调用）。
- Produces: 无（纯测试）。

- [ ] **Step 1: 写测试**

把 `factory/daemon/tests/h1_crash_recovery.rs` 顶部的 `use` 区扩为：

```rust
use abi::{AgentInfo, AgentState, ExitReason, ExitStatus, Request, Response};
use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::tickets::{TicketParty, TicketStatus};
use factory_core::workflow::WorkItemStatus;
use factoryd::{FactoryRequest, FactoryResponse};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
```

在文件末尾追加：

```rust
/// tools.d 里的测试插件：槽位 kb.docs 同时在 AiReq 与 AiDesign 的白名单里。
/// 传输用不可达 URL 的 mcp_http——宿主上永远不会有任何东西被执行。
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

/// 测试内的 agentd 替身：只实现 factoryd 用到的请求，状态全在内存。
struct StubAgentd {
    state: Arc<StubState>,
}

#[derive(Default)]
struct StubState {
    next_aid: AtomicU32,
    agents: Mutex<BTreeMap<u32, AgentInfo>>,
    released: Mutex<BTreeSet<u32>>,
    cv: Condvar,
}

impl StubAgentd {
    fn start(sock: &Path) -> Self {
        let _ = std::fs::remove_file(sock);
        let listener = UnixListener::bind(sock).expect("绑定 agentd 替身");
        let state = Arc::new(StubState::default());
        let st = state.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let st = st.clone();
                std::thread::spawn(move || {
                    let Ok(req) = abi::read_msg::<Request>(&mut s) else { return };
                    let resp = st.respond(req);
                    let _ = abi::write_msg(&mut s, &resp);
                });
            }
        });
        Self { state }
    }

    /// 放行对 `aid` 的 `Wait`：之后才连上的等待连接立即拿到退出状态。
    fn release(&self, aid: u32) {
        self.state.released.lock().unwrap().insert(aid);
        self.state.cv.notify_all();
    }
}

impl StubState {
    fn info(&self, aid: u32) -> Option<AgentInfo> {
        self.agents.lock().unwrap().get(&aid).cloned()
    }

    fn respond(&self, req: Request) -> Response {
        match req {
            Request::Spawn(_) => {
                let aid = self.next_aid.fetch_add(1, Ordering::SeqCst) + 1;
                self.agents.lock().unwrap().insert(
                    aid,
                    AgentInfo {
                        aid,
                        parent: 0,
                        name: format!("stub-{aid}"),
                        state: AgentState::Running,
                        quota: abi::Quota::unspecified(),
                        pid: None,
                        exit: None,
                        labels: BTreeMap::new(),
                    },
                );
                Response::Spawned(aid)
            }
            Request::Wait { aid } => {
                let mut released = self.released.lock().unwrap();
                while !released.contains(&aid) {
                    released = self.cv.wait(released).unwrap();
                }
                Response::Status(ExitStatus { code: Some(0), signal: None, reason: ExitReason::Normal })
            }
            Request::Info { aid } => match self.info(aid) {
                Some(i) => Response::Info(i),
                None => Response::Err { code: abi::ESRCH, message: "no such agent".into() },
            },
            Request::List => Response::List(vec![]),
            Request::Logs { .. } => Response::Logs(String::new()),
            Request::Suspend { .. }
            | Request::Resume { .. }
            | Request::Kill { .. }
            | Request::Checkpoint { .. } => Response::Ok,
        }
    }
}

fn running_aid(resp: FactoryResponse) -> u32 {
    match resp {
        FactoryResponse::Workflow(item) => match item.status {
            WorkItemStatus::Running { aid } => aid,
            other => panic!("预期 Running，得到 {other:?}"),
        },
        other => panic!("预期 Workflow，得到 {other:?}"),
    }
}

fn audits(resp: FactoryResponse) -> Vec<factory_core::governance::GovernanceAudit> {
    match resp {
        FactoryResponse::Audits(v) => v,
        other => panic!("预期 Audits，得到 {other:?}"),
    }
}

fn workflow_create(id: &str, ws: &Path) -> FactoryRequest {
    FactoryRequest::WorkflowCreate {
        id: id.into(),
        space_id: "dept-1".into(),
        title: "t".into(),
        description: "d".into(),
        workspace: ws.to_string_lossy().into_owned(),
        line: None,
    }
}

/// 快照与 WAL 的合并文本：压缩过也没关系，授权记录要么在快照里要么在 WAL 里。
fn durable_text(dir: &Path) -> String {
    let mut s = std::fs::read_to_string(dir.join("factory.state.json")).unwrap_or_default();
    s.push_str(&std::fs::read_to_string(dir.join("factory.state.wal.jsonl")).unwrap_or_default());
    s
}

fn wait_for_exit_recorded(dir: &Path, id: &str, aid: u32) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let FactoryResponse::Workflow(item) = call(dir, FactoryRequest::WorkflowGet { id: id.into() }) {
            if item.last_exit.is_some_and(|e| e.aid == aid) {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("阶段 Agent aid={aid} 的退出状态在 10 秒内没有被记录");
}

#[test]
fn state_grants_audits_and_watchers_survive_sigkill() {
    let dir = tmp("recovery");
    let ws = dir.join("workspaces").join("wf");
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), PLUGIN_TOML).unwrap();
    let stub = StubAgentd::start(&dir.join("agentd.sock"));

    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);

    assert!(matches!(call(&dir, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let asset = AssetRecord {
        id: "comp-a".into(),
        kind: AssetKind::Component,
        name: "comp-a".into(),
        version: "1.0.0".into(),
        rel_path: "components/comp-a".into(),
        source_line: "component".into(),
        shared_verified: false,
        tags: vec![],
    };
    assert!(matches!(call(&dir, FactoryRequest::AssetRegister(asset)), FactoryResponse::Asset(_)));
    assert!(matches!(call(&dir, FactoryRequest::AssetPromote { id: "comp-a".into() }), FactoryResponse::Asset(_)));
    assert!(matches!(
        call(
            &dir,
            FactoryRequest::TicketOpen {
                id: "t-1".into(),
                space_id: "dept-1".into(),
                reporter: "bob".into(),
                reporter_party: TicketParty::EndUser,
                title: "t".into(),
                detail: "d".into(),
            }
        ),
        FactoryResponse::Ticket(_)
    ));
    assert!(matches!(
        call(&dir, FactoryRequest::TicketTriage { id: "t-1".into(), ops_owner: "ops".into() }),
        FactoryResponse::Ticket(_)
    ));
    assert!(matches!(
        call(&dir, FactoryRequest::TicketResolve { id: "t-1".into(), resolution: "fixed".into() }),
        FactoryResponse::Ticket(_)
    ));
    assert!(matches!(call(&dir, FactoryRequest::TicketClose { id: "t-1".into() }), FactoryResponse::Ticket(_)));
    let aid = running_aid(call(&dir, workflow_create("wf-1", &ws)));
    assert_eq!(aid, 1);
    let audits_before = audits(call(&dir, FactoryRequest::AuditList));
    assert!(!audits_before.is_empty());

    // 第一次 kill -9
    child.kill().expect("SIGKILL factoryd");
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "factoryd 应被 SIGKILL 终止: {status:?}");
    drop(child);

    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    match call(&dir, FactoryRequest::SpaceList) {
        FactoryResponse::Spaces(v) => assert!(v.iter().any(|s| s.id == "dept-1"), "空间必须恢复"),
        other => panic!("预期 Spaces，得到 {other:?}"),
    }
    match call(&dir, FactoryRequest::AssetSearch { kind: None, keyword: None, verified_only: true }) {
        FactoryResponse::Assets(v) => assert_eq!(v.len(), 1, "已晋升资产必须恢复"),
        other => panic!("预期 Assets，得到 {other:?}"),
    }
    match call(&dir, FactoryRequest::TicketList) {
        FactoryResponse::Tickets(v) => assert_eq!(v[0].status, TicketStatus::Closed, "工单必须停在关闭态"),
        other => panic!("预期 Tickets，得到 {other:?}"),
    }
    assert_eq!(running_aid(call(&dir, FactoryRequest::WorkflowGet { id: "wf-1".into() })), 1);
    let audits_after = audits(call(&dir, FactoryRequest::AuditList));
    assert_eq!(audits_after.len(), audits_before.len() + 1, "重载的条目 + 本次 AuditList 自己的一条");
    assert_eq!(&audits_after[..audits_before.len()], &audits_before[..], "审计列表必须从磁盘重载");
    assert!(durable_text(&dir).contains("\"ToolGrant\":{\"aid\":1"), "授权记录必须落盘");

    // 重启后等待线程已重接：放行后退出状态被记录
    stub.release(1);
    wait_for_exit_recorded(&dir, "wf-1", 1);

    // 推进到下一阶段：旧 aid 撤销、新 aid 授权
    let next = running_aid(call(&dir, FactoryRequest::WorkflowAdvance { id: "wf-1".into(), artifact: None }));
    assert_eq!(next, 2);

    // 第二次 kill -9
    child.kill().expect("SIGKILL factoryd");
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "factoryd 应被 SIGKILL 终止: {status:?}");
    drop(child);

    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    assert_eq!(running_aid(call(&dir, FactoryRequest::WorkflowGet { id: "wf-1".into() })), 2);
    let durable = durable_text(&dir);
    assert!(durable.contains("\"ToolRevoke\":{\"aid\":1}"), "旧 aid 的撤销记录必须在: {durable}");
    assert!(durable.contains("\"ToolGrant\":{\"aid\":2"), "新 aid 的授权记录必须在: {durable}");
    let _ = child.kill();
    let _ = child.wait();
}

/// Linux 才有对端 pid（SO_PEERCRED），Tool Proxy 入口只在 Linux 可用。
#[cfg(target_os = "linux")]
#[test]
fn restored_grant_is_visible_to_the_tool_proxy_after_sigkill() {
    let dir = tmp("proxy-grant");
    let ws = dir.join("workspaces").join("wf");
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), PLUGIN_TOML).unwrap();
    let _stub = StubAgentd::start(&dir.join("agentd.sock"));
    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    assert!(matches!(call(&dir, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    assert_eq!(running_aid(call(&dir, workflow_create("wf-1", &ws))), 1);
    child.kill().expect("SIGKILL factoryd");
    let _ = child.wait();
    drop(child);

    let mut child = spawn_factoryd(&dir);
    wait_ready(&dir);
    // 冒充对端 pid：把测试进程自己的 pid 写成 aid 1 与 aid 99 的属主
    let my_pid = std::process::id();
    for aid in [1, 99] {
        std::fs::write(dir.join("proc").join(aid.to_string()), format!("aid={aid}\npid={my_pid}\n")).unwrap();
    }
    let invoke = |aid: u32| {
        call(
            &dir,
            FactoryRequest::ToolProxy(factory_toolbus::ToolProxyRequest::Invoke {
                aid,
                slot: "kb.docs".into(),
                method: "nope".into(),
                arguments: serde_json::json!({}),
            }),
        )
    };
    match invoke(1) {
        FactoryResponse::ToolProxy(factory_toolbus::ToolProxyResponse::Err { message, .. }) => {
            assert!(message.contains("未声明方法"), "已恢复授权的 aid 应走到方法校验，而不是 ungranted: {message}");
        }
        other => panic!("预期 ToolProxy 拒绝，得到 {other:?}"),
    }
    match invoke(99) {
        FactoryResponse::ToolProxy(factory_toolbus::ToolProxyResponse::Err { message, .. }) => {
            assert!(message.contains("未获授权槽位"), "未授权 aid 应被 ungranted 拒绝: {message}");
        }
        other => panic!("预期 ToolProxy 拒绝，得到 {other:?}"),
    }
    let _ = child.kill();
    let _ = child.wait();
}
```

- [ ] **Step 2: 运行，确认通过**

Run: `cargo test -p factoryd --offline --test h1_crash_recovery`
Expected: PASS（4 个测试；`restored_grant_is_visible_to_the_tool_proxy_after_sigkill` 只在 Linux 编译运行）。若失败，按报错修正测试或实现，不要放宽断言。

- [ ] **Step 3: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`
Expected: 全部通过。

- [ ] **Step 4: 容器门禁并归档日志**

```bash
{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h1-fix-make-test-cargo-2026-12-17.log 2>&1
tail -5 docs/superpowers/audits/evidence/h1-fix-make-test-cargo-2026-12-17.log
```

Expected: 最后一行 `exit=0`，测试全绿（Linux 下真实进程测试含 Tool Proxy 场景共 5 个 `h1_crash_recovery` 测试）。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/tests/h1_crash_recovery.rs docs/superpowers/audits/evidence/h1-fix-make-test-cargo-2026-12-17.log
git commit -m "test(factoryd): cover SIGKILL recovery with a real process and an agentd stub"
```

---

### Task 9: 压缩不得丢掉触发它的那条记录（紧接任务 5 执行，在任务 6 之前）

任务 5 的评审发现一个先于本计划存在的缺陷：`grant_tools` / `revoke_tools` 先落盘再改内存，所以 `persist_wal` 传给 `FactoryWal::append` 的快照**不含**本次记录；而 `append` 先把记录写进 WAL，再用这份快照压缩并清空 WAL。于是当一条工具授权 / 撤销恰好触发压缩（生产阈值 32）时，它既不在快照里、又随 WAL 清空而消失——客户端收到了成功，记录却不在盘上。其余 17 个写入点都是先改内存再落盘，快照已含本次记录，不受影响。

修法：把约定统一成“传给 `append` 的快照必须已经包含本次记录”。`append` 保持“先写记录、够数再压缩”的顺序（规格 §5 的崩溃表原样成立）；`grant_tools` / `revoke_tools` 先在快照副本上重放本次记录再落盘，仍是先落盘、后改内存。另外补上任务 5 评审的三条小项（重启时打印作废授权条数、`AwaitingApproval` 恢复判定的测试、撤销记录落盘的断言）。

> 修订记录：本任务第一版把 `append` 改成“先压缩、再写记录”。实现后复核发现，17 个先改内存的写入点会因此把同一条记录既压进快照又留在 WAL 里，重启重放时 `WorkflowUpdateStatus` / `WorkflowRecordArtifact` 这类 push 型记录会重复一条（实测 `history = ["a0","a1","a1","a2"]`）。本节是更正后的版本：两个 core 测试的压缩阈值（3 与 2）、daemon 测试对授权落盘位置的判定、`persist_wal` 的写法、`grant_tools` 走 `apply` 校验，均按第二轮实现与任务评审的小项定稿。

**Files:**
- Modify: `factory/core/src/wal.rs`（`append` 恢复为“先写后压缩”、测试）
- Modify: `factory/daemon/src/lib.rs`（`wal_append`；`grant_tools` / `revoke_tools` 传入含本次记录的快照）
- Modify: `factory/daemon/tests/h1_persistence_fail_stop.rs`（追加 1 个测试；门禁测试加 `wal_append`；两处既有断言 / 注释修正）

**Interfaces:**
- Consumes: 任务 1–2 的 `FactoryWal::{new, load, append, compact, wal_path}`、`FactoryStateSnapshot`、`FactoryWalOp`；任务 5 的 `ToolGrantRecord` 与 `grant_tools` / `revoke_tools`；进程内测试现有的 `tmp` / `new_service` / `boot` / `call` / `space` 辅助。
- Produces: `append` 的签名不变、约定为“`state` 已含 `op`”；daemon 私有方法 `wal_append(&mut self, snap: FactoryStateSnapshot, op: &FactoryWalOp) -> Result<(), String>`（后续任务不依赖）。

- [ ] **Step 1: core 测试（定稿）**

`factory/core/src/wal.rs` 的 `mod tests` 里要有下面三个测试（`Space` / `SpaceKind` / `Quota` / `StageEvent` / `Stage` / `work_item` 都已在测试模块里）。阈值按“先写后压缩”定：压缩在**写完**第 `compact_every` 条之后触发。

```rust
    #[test]
    fn append_compacts_after_writing_with_the_op_in_the_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 3);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        // 约定：传给 append 的 state 已经包含本次的 op（先改内存，再落盘）。
        for id in ["dept-a", "dept-b", "dept-c"] {
            let op = FactoryWalOp::SpaceCreate(mk(id));
            state.apply(&op).unwrap();
            wal.append(&state, &op).unwrap();
        }

        // 第三次追加写完 dept-c 后 WAL 已有 3 行 → 压缩：快照含三条，WAL 清空。
        let snap_text = std::fs::read_to_string(&snap_path).expect("压缩必须写出快照");
        for id in ["dept-a", "dept-b", "dept-c"] {
            assert!(snap_text.contains(id), "快照必须含触发压缩的那条记录: {id}");
        }
        let wal_text = std::fs::read_to_string(wal.wal_path()).unwrap();
        assert!(wal_text.is_empty(), "压缩后 WAL 必须清空");

        let recovered = FactoryWal::new(snap_path, 3).load().expect("加载应成功");
        for id in ["dept-a", "dept-b", "dept-c"] {
            assert!(recovered.spaces.get(id).is_some(), "{id} 重启后必须仍在");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn compaction_does_not_duplicate_a_pushed_record_on_replay() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-push-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 1);
        let mut state = FactoryStateSnapshot::default();

        state.workflows.create(work_item("wf-push")).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(work_item("wf-push"))).unwrap();

        let event = StageEvent { stage: Stage::ProjectMgmt, action: "advance".into(), detail: "d".into(), ts_ms: 0 };
        let op = FactoryWalOp::WorkflowUpdateStatus {
            id: "wf-push".into(),
            stage: Stage::ProjectMgmt,
            status: WorkItemStatus::Running { aid: 1 },
            event,
        };
        state.apply(&op).unwrap(); // 先改内存
        wal.append(&state, &op).unwrap(); // 再落盘：写完这条后达到阈值 → 压缩（快照含这条，WAL 清空）

        let recovered = FactoryWal::new(snap_path, 1).load().expect("加载应成功");
        let item = recovered.workflows.get("wf-push").unwrap();
        assert_eq!(item.history.len(), 1, "压缩后的重放不得把同一条记录再追加一遍");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_reports_compaction_failure_with_the_op_on_disk() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-order-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 2);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str| Space {
            id: id.into(),
            name: id.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let first = FactoryWalOp::SpaceCreate(mk("dept-a"));
        state.apply(&first).unwrap();
        wal.append(&state, &first).unwrap();

        // 让压缩的快照步骤失败：临时文件路径被一个目录占住。
        let tmp = snap_path.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let second = FactoryWalOp::SpaceCreate(mk("dept-b"));
        state.apply(&second).unwrap();
        assert!(wal.append(&state, &second).is_err(), "压缩失败时 append 必须返回 Err");

        // 规格 §5 崩溃表第 2 行：旧快照 + WAL（两条记录 + 标记行）→ 全部重放，两条都在。
        let wal_text = std::fs::read_to_string(wal.wal_path()).unwrap();
        assert!(wal_text.contains("dept-a") && wal_text.contains("dept-b"), "记录已落盘，压缩失败不得回滚: {wal_text}");
        let recovered = FactoryWal::new(snap_path, 2).load().expect("加载应成功");
        assert!(recovered.spaces.get("dept-a").is_some());
        assert!(recovered.spaces.get("dept-b").is_some(), "已写进 WAL 的记录重启后必须仍在");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

`a_torn_tail_does_not_swallow_the_next_appended_op` 里，`wal.append(&FactoryStateSnapshot::default(), &FactoryWalOp::SpaceCreate(sp)).unwrap();` 改为按约定传“已含本次记录”的状态：

```rust
        let op = FactoryWalOp::SpaceCreate(sp);
        let mut state = FactoryStateSnapshot::default();
        state.apply(&op).unwrap();
        wal.append(&state, &op).unwrap();
```

- [ ] **Step 2: `append`（core，定稿）**

`factory/core/src/wal.rs`：把 `append` 整体替换为（`open_wal_for_append` 保留，导入不动）：

```rust
    /// 追加一条记录。`state` 必须**已经包含** `op`（重放 `op` 之后的状态）：
    /// 压缩在 `op` 写进 WAL 之后用它生成快照，规格 §5 的崩溃表才成立。
    /// 压缩失败时返回 `Err`，此时 `op` 与标记行都已在 WAL 里（崩溃表第 2 行）。
    pub fn append(&mut self, state: &FactoryStateSnapshot, op: &FactoryWalOp) -> std::io::Result<()> {
        if let Some(dir) = self.wal_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut line = serde_json::to_string(op).map_err(std::io::Error::other)?;
        line.push('\n');
        let mut f = self.open_wal_for_append()?;
        f.write_all(line.as_bytes())?;
        f.sync_data()?;

        self.pending_ops += 1;
        if self.pending_ops >= self.compact_every {
            self.compact(state)?;
            self.pending_ops = 0;
        }
        Ok(())
    }
```

不要改 `load`、`compact`、`open_wal_for_append`。

- [ ] **Step 3: daemon 侧测试（定稿）**

`factory/daemon/tests/h1_persistence_fail_stop.rs` 末尾追加（`RoleKind` 已在顶部导入）：

```rust
#[test]
fn a_grant_that_triggers_compaction_is_not_lost() {
    let dir = tmp("grant-compact");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    // daemon 的压缩阈值是 32：先落 31 条记录，让下一条（工具授权）触发压缩。
    for i in 0..31 {
        let resp = call(&svc, FactoryRequest::SpaceCreate(space(&format!("dept-{i}"))));
        assert!(matches!(resp, FactoryResponse::Ok), "第 {i} 条必须成功: {resp:?}");
    }
    let wal_path = dir.join("factory.state.wal.jsonl");
    assert_eq!(std::fs::read_to_string(&wal_path).unwrap().lines().count(), 31, "授权必须是第 32 条记录");

    let resp = call(
        &svc,
        FactoryRequest::DispatchTask {
            space_id: "dept-1".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "p".into(),
            extra_quota: None,
            line: None,
        },
    );
    let aid = match resp {
        FactoryResponse::Dispatched { aid, .. } => aid,
        other => panic!("预期 Dispatched，得到 {other:?}"),
    };
    drop(svc);

    // 这次授权必须真的触发了压缩，否则下面的断言在回归时会悄悄空转。
    let snap_text = std::fs::read_to_string(dir.join("factory.state.json")).unwrap_or_default();
    let wal_text = std::fs::read_to_string(&wal_path).unwrap_or_default();
    assert!(wal_text.is_empty(), "第 32 条记录必须触发压缩并清空 WAL: {wal_text}");

    // 授权要么在 WAL 里（未压缩），要么在快照的 tool_grants 里（已压缩），必须恰好在一处。
    let snap: serde_json::Value = serde_json::from_str(&snap_text).unwrap_or(serde_json::Value::Null);
    let in_snapshot = snap["tool_grants"].as_object().is_some_and(|m| m.contains_key(&aid.to_string()));
    let in_wal = wal_text.matches(&format!("\"ToolGrant\":{{\"aid\":{aid}")).count();
    assert_eq!(in_snapshot as usize + in_wal, 1, "触发压缩的授权记录必须恰好落盘一次: {snap_text}{wal_text}");
}
```

另追加测试（底座替身 `SharedRuntime` 改成 `SharedRuntime(Arc<MockRuntimeClient>, bool)`，第二个字段为 true 时 `spawn` 返回 aid 0，并加构造器 `spawning_zero_aid()`）：

```rust
/// 底座返回 aid 0 时授权校验不过：这次派发失败（EINVAL，不是 EIO），已起跑的 Agent 被回收，
/// 服务不停机，被拒的授权不落盘。
#[test]
fn a_grant_rejected_by_validation_fails_the_dispatch_without_halting() {
    let dir = tmp("grant-reject");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::spawning_zero_aid();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));

    let resp = call(&svc, workflow_create("wf-1", &ws));
    assert_eq!(err_code(&resp), abi::EINVAL, "校验失败是请求不合法，不是 I/O 错误");
    {
        let g = svc.lock().unwrap();
        assert!(!g.is_halted(), "校验失败不停机");
        assert!(g.workflows.get("wf-1").is_none(), "派发失败不得留下工单");
    }
    let wal_text = std::fs::read_to_string(dir.join("factory.state.wal.jsonl")).unwrap_or_default();
    assert!(!wal_text.contains("ToolGrant"), "被拒的授权不得落盘: {wal_text}");
    assert!(rt.0.killed_trees.lock().unwrap().contains(&0), "已起跑的 Agent 必须被回收");
    assert!(
        matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-2"))), FactoryResponse::Ok),
        "服务照常可用"
    );
}
```

同文件两处修正：

- `the_record_that_triggers_compaction_survives_a_restart` 的注释 `// daemon 的压缩阈值是 32：第 33 条记录会触发压缩。` 改为 `// daemon 的压缩阈值是 32：第 32 条记录触发压缩，第 33 条落在清空后的 WAL 里。`
- `tool_grants_survive_restart_only_for_the_current_stage_agent` 里撤销记录的断言改为用 `aid` 拼出来：

```rust
    let wal_text = std::fs::read_to_string(dir.join("factory.state.wal.jsonl")).unwrap();
    let revoke = format!("\"ToolRevoke\":{{\"aid\":{aid}}}");
    assert!(wal_text.contains(&revoke), "撤销必须落进 WAL: {wal_text}");
```

- [ ] **Step 4: daemon 侧实现（定稿）**

`factory/daemon/src/lib.rs`：在 `impl` 块之前加模块级枚举：

```rust
/// `grant_tools` 的两类失败：校验不过（本次请求不合法，未落盘、不停机）与落盘失败（服务已停机）。
enum GrantFailure {
    Invalid(String),
    Persist(String),
}
```

把 `persist_wal`、`grant_tools`、`revoke_tools` 三个方法整体替换为（`ToolGrantRecord` 的导入若不再被引用则一并去掉）：

```rust
    fn persist_wal(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        let snap = self.snapshot();
        if let Err(msg) = self.wal_append(snap, op) {
            return Err(msg);
        }
        Ok(())
    }

    /// 把一条记录写进 WAL。`snap` 必须已经包含这条记录：调用点要么先改内存再落盘，
    /// 要么像 `grant_tools` / `revoke_tools` 那样先在副本上算出落盘后的状态。
    fn wal_append(&mut self, snap: FactoryStateSnapshot, op: &FactoryWalOp) -> Result<(), String> {
        match self.wal.append(&snap, op) {
            Ok(()) => Ok(()),
            Err(e) => Err(self.halt(format!("WAL 持久化失败: {e}"))),
        }
    }

    /// 授予工具槽位：先落 WAL，再改内存。传给 WAL 的快照先在副本上重放这条授权——
    /// `append` 要求快照已含本次记录，否则触发压缩的那条授权会丢。
    /// 重放走的是与重启后重放相同的校验；被拒时不写任何东西、内存也不变，只让本次请求失败
    /// （校验失败不是落盘失败，不停机）。
    fn grant_tools(
        &mut self,
        aid: Aid,
        slots: Vec<String>,
        workspace: PathBuf,
    ) -> Result<(), GrantFailure> {
        let op = FactoryWalOp::ToolGrant { aid, slots: slots.clone(), workspace: workspace.clone() };
        let mut snap = self.snapshot();
        if let Err(msg) = snap.apply(&op) {
            return Err(GrantFailure::Invalid(format!("工具授权记录未通过校验，未落盘: {msg}")));
        }
        if let Err(msg) = self.wal_append(snap, &op) {
            return Err(GrantFailure::Persist(msg));
        }
        self.proxy.grant(aid, slots, workspace);
        Ok(())
    }

    /// 撤销工具槽位：先落 WAL，再改内存。
    fn revoke_tools(&mut self, aid: Aid) -> Result<(), String> {
        let mut snap = self.snapshot();
        snap.tool_grants.remove(&aid);
        if let Err(msg) = self.wal_append(snap, &FactoryWalOp::ToolRevoke { aid }) {
            return Err(msg);
        }
        self.proxy.revoke(aid);
        Ok(())
    }
```

同文件 `dispatch_task` 里 `match self.runtime.spawn(&spec)` 的 `Ok(aid)` 分支改为（派发失败时 Agent 已起跑但没有工单认领也没有授权，回收它）：

```rust
            Ok(aid) => {
                if let Err(failure) = self.grant_tools(aid, resolved_slots, workspace_canon) {
                    // 派发失败：已起跑的 Agent 没有工单认领也没有授权，收回它，
                    // 不留控制面不认识的孤儿（aid 0 在 agentd 里查无此人，回收是空操作）。
                    let _ = self.runtime.kill_tree(aid);
                    return match failure {
                        GrantFailure::Invalid(msg) => {
                            eprintln!("factoryd: 工具授权未通过校验，aid={aid}: {msg}");
                            FactoryResponse::Err { code: abi::EINVAL, message: msg }
                        }
                        GrantFailure::Persist(msg) => {
                            FactoryResponse::Err { code: abi::EIO, message: msg }
                        }
                    };
                }
                FactoryResponse::Dispatched { aid, effective_quota, resolved_tools }
            }
```

`factory/daemon/tests/h1_persistence_fail_stop.rs` 里，把门禁的列表改为：

```rust
    for (name, needle) in [
        ("persist_wal", "self.persist_wal("),
        ("wal_append", "self.wal_append("),
        ("record_audit", "self.record_audit("),
        ("audit_log.append", "self.audit_log.append("),
    ] {
```

- [ ] **Step 5: 运行 core 与进程内测试**

Run: `cargo test -p factory-core --offline wal::tests && cargo test -p factoryd --offline --test h1_persistence_fail_stop`

Expected: core 20 个 WAL 测试、进程内 10 个测试全部通过，无警告（门禁计数：`persist_wal` 20、`wal_append` 3、`record_audit` 8、`audit_log.append` 2）。

- [ ] **Step 6: 运行全部本地测试**

Run: `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: 全部通过（126 个），无警告。

- [ ] **Step 7: 提交**

```bash
git add factory/core/src/wal.rs factory/daemon/src/lib.rs factory/daemon/tests/h1_persistence_fail_stop.rs
git commit -m "fix(factory): validate tool grants before persisting and harden the compaction tests"
```
