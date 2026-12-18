# P2 沙箱 / 跨 agentd 重启 / 真实上游门禁 实现计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用一条新增的 `#[ignore]` 集成测试，在特权 aarch64 容器里实测 P2 门禁 2 的三件事——worker 跑在沙箱里且零外网、DEEP 挂起后跨 agentd 进程重启仍可审批续跑、上游是本机真实模型——并存档门禁日志。

**Architecture:** 新测试 `agentd/tests/p2_deep_gate_sandbox_restart.rs` 复用 `p2_workflow_deep_gate.rs` 的五阶段流水线与门禁流程，只换三处：agentd 从进程内 `boot_server` 换成真实子进程（`CARGO_BIN_EXE_agentd`，`RONGOS_SANDBOX=1` + `RONGOS_CGROUP=on`）；DEEP 挂起后 `kill -9` agentd 并用同样环境重启，审批与 resume 发生在重启后的进程上；网关的上游从脚本 SSE 换成真实模型。gateway 与 factoryd 仍是测试进程内的真实代码。现有 `p2_workflow_deep_gate.rs` 一字不改，常规门禁不受影响。

**Tech Stack:** Rust 集成测试（agentd 包）、`cargo --target aarch64-unknown-linux-musl --offline`、Docker（OrbStack；`--privileged --cgroupns=host --platform linux/arm64`，镜像 `rongos/build-arm64`）、本机 ollama（`qwen4:latest`，OpenAI 兼容端点 `http://host.docker.internal:11434/v1/chat/completions`）。

**Spec:** 无独立规格文件。设计于 2026-12-18 在对话中确认：上游先用已安装的 ollama 模型 `qwen4:latest`，实测失败才换；范围只含门禁 2 的三件事（沙箱、跨 agentd 重启、真实上游），不含路线图里 P2 的"真实需求场景"，不动 P2-1 的 MCP 测试；`agentd/tests/p2_factory_real_mcp.rs` 里的 `mcp_stdio` 本轮不动，记为 open item。

## Global Constraints

- 宿主侧不新增任何执行命令的路径；测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。本测试不注册任何工具插件，也不设 `RONGOS_WORKER_ALLOW_EXEC`。
- 只许新增 `agentd/tests/p2_deep_gate_sandbox_restart.rs` 与 `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log`。不改 `agentd/`、`factory/`、`agents/`、`gateway/`、`librongos/`、`abi/` 的任何生产代码，不改 `agentd/tests/p2_workflow_deep_gate.rs`，不改 `agentd/tests/p2_factory_real_mcp.rs`。实测暴露生产缺陷时停下来报告，不在本计划内修。
- 编译零警告。
- 新测试标 `#[ignore]`，常规门禁不跑它；只在 Task 2 逐字给出的特权 aarch64 容器命令里单独运行。
- 不调用任何付费接口；上游是本机 ollama 的 `qwen4:latest`。
- 提交信息只写主题行，不加署名行。
- 常规门禁回归：`make test-cargo` 退出码 0，ignored 计数比基线（2）多 1。

## File Structure

- `agentd/tests/p2_deep_gate_sandbox_restart.rs`（新增）：唯一的实现文件。真实 agentd 子进程管理、沙箱与零外网断言、跨重启续跑、真实上游五阶段流水线。
- `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log`（新增）：Task 2 的门禁日志。
- 文档（Task 3，控制者执行）：`docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md`、`docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`。

## 背景事实（实现者不必重新查证）

- `agentd::run` 在 bind 前会 `remove_file(sock)`，所以 `kill -9` 后残留的 socket 文件不会挡住重启；但"socket 文件存在"不等于"新进程已就绪"，就绪判断必须用"能连上"。
- checkpoint 根目录 `/var/lib/rongos/agents` 是 `agentd/src/checkpoint.rs` 里的常量，没有环境变量可改；每个 Agent 一个目录 `<aid>/`，DEEP 挂起写 `checkpoint` 与 `entry.toml`。
- 沙箱（`agentd/src/sandbox.rs`）给子进程 `unshare(CLONE_NEWNET|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNS)`，把 `/` 设为私有，只读重挂指定路径，再用 64 MB tmpfs 盖住 `/tmp`；其余路径（如 `/var/tmp`）保持可写可见。所以 socket、bundle、workspace、日志目录都不能放在 `/tmp`。
- 网关 `Provider::OpenAi` 走 `cfg.upstream_url`；只有 `api_key` 为 `Some` 时才发 `stream_options.include_usage`，账本才有真实 token 数。上游调用单次总时限 60 秒，流式调用不重试。
- worker 没有工具调用时打印 `[worker] done steps=.. tokens_in=.. tokens_out=..` 并以 0 退出；12 步内一直调工具则以 1 退出。
- agentd 真实二进制没有信号处理器；DEEP 挂起后进程已 SIGKILL 释放，`pid` 为 `None`；重启时从 `entry.toml` 重建 `Suspended{deep:true}` 记录。
- factoryd 的阶段退出等待线程在 agentd 不可达时会按瞬时错误重试（约 131 秒容忍），所以测试里的"杀掉再立刻拉起"在容忍范围内。
- cgroup v2 只在 `--cgroupns=host` 的特权容器里可用；默认 cgroup 命名空间下 agentd 写 `cgroup.subtree_control` 会报 I/O 错误。
- x86_64 容器跑在 Rosetta 下，seccomp BPF 不可用，`RONGOS_SANDBOX=1` 在那里跑不起来；所以门禁固定用 aarch64。

---

### Task 1: 新增沙箱 / 跨重启 / 真实上游集成测试

**Files:**
- Create: `agentd/tests/p2_deep_gate_sandbox_restart.rs`

**Interfaces:**
- Consumes（既有，不改）：`common::{target_bin, write_bundle}`、`factoryd::{FactoryService, FactoryRequest, FactoryResponse, auth::ActorDirectory, cred::UdsCaller}`、`factory_core::{governance::ActorRole, roles::Stage, runtime::LocalLibrongosClient, space::{Space, SpaceKind}, workflow::WorkItemStatus, budget::read_budget_view}`、`gateway::{Config, Provider, run}`、`librongos::{info, logs}`、`abi`。
- Produces：测试函数 `p2_sandboxed_five_stage_workflow_survives_agentd_restart_with_real_upstream`；环境变量契约 `P2_UPSTREAM_URL` / `P2_UPSTREAM_MODEL` / `P2_UPSTREAM_KEY`（缺一即 panic）；门禁日志里的证据行前缀 `p2_sandbox:`。

- [ ] **Step 1: 写测试文件**

创建 `agentd/tests/p2_deep_gate_sandbox_restart.rs`，内容逐字如下：

```rust
//! P2 门禁 2 的沙箱 / 跨 agentd 重启 / 真实上游形态（2026-12-18）。
//!
//! 与 `p2_workflow_deep_gate.rs` 的差别：
//! 1. agentd 是真实子进程（`CARGO_BIN_EXE_agentd`），带 `RONGOS_SANDBOX=1` 与 `RONGOS_CGROUP=on`；
//!    gateway 与 factoryd 仍是测试进程内的真实代码。
//! 2. DEEP 挂起后 `kill -9` agentd 并重启，审批与 resume 发生在重启后的 agentd 上。
//! 3. 上游是真实模型（`P2_UPSTREAM_URL` / `P2_UPSTREAM_MODEL` / `P2_UPSTREAM_KEY`），不是脚本 SSE。
//! 4. 运行目录在 `/var/tmp`：沙箱会给子进程挂空 tmpfs 盖住 `/tmp`。
//!
//! 只在特权 aarch64 容器里单独运行（`--ignored`），命令见
//! `docs/superpowers/plans/2026-12-18-rongos-p2-sandbox-deep-gate.md`。
//! 必须独占容器：checkpoint 根目录 `/var/lib/rongos/agents` 是硬编码的，本测试开头会清空它。

mod common;

use common::{target_bin, write_bundle};
use factory_core::governance::ActorRole;
use factory_core::roles::Stage;
use factory_core::runtime::LocalLibrongosClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::WorkItemStatus;
use factoryd::{auth::ActorDirectory, cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CHECKPOINT_ROOT: &str = "/var/lib/rongos/agents";

fn env_required(key: &str) -> String {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panic!("{key} 未设置：本测试需要真实上游，运行命令见计划"))
}

/// 真实 agentd 子进程。socket 就绪以"能连上"为准：重启前残留的 socket 文件仍在，`exists()` 会骗人。
struct Agentd {
    child: Child,
}

impl Agentd {
    fn start(sock: &Path, proc_dir: &Path, runtime_state: &Path, log_dir: &Path, gw_sock: &Path) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_agentd"))
            .env("RONGOS_SOCK", sock)
            .env("RONGOS_PROC_DIR", proc_dir)
            .env("RONGOS_RUNTIME_STATE", runtime_state)
            .env("RONGOS_AGENT_LOG_DIR", log_dir)
            .env("RONGOS_GATEWAY_SOCK", gw_sock)
            .env("RONGOS_SANDBOX", "1")
            .env("RONGOS_CGROUP", "on")
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("拉起真实 agentd 失败: {e}"));
        let mut agentd = Self { child };
        for _ in 0..200 {
            if UnixStream::connect(sock).is_ok() {
                return agentd;
            }
            assert!(
                agentd.child.try_wait().unwrap().is_none(),
                "agentd 启动后立即退出（检查 RONGOS_SANDBOX / RONGOS_CGROUP 环境）"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("agentd socket 10 秒内未就绪: {}", sock.display());
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 沙箱与零外网断言：worker 必须在独立网络命名空间里、只有 lo、开了 seccomp 与 no_new_privs。
fn assert_sandboxed(aid: abi::Aid) {
    let self_net = std::fs::read_link("/proc/self/ns/net").expect("读自身 netns");
    for _ in 0..250 {
        let Ok(info) = librongos::info(aid) else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        let Some(pid) = info.pid else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        // 进程可能刚好退出：读不到就重来
        let (Ok(child_net), Ok(devs), Ok(status)) = (
            std::fs::read_link(format!("/proc/{pid}/ns/net")),
            std::fs::read_to_string(format!("/proc/{pid}/net/dev")),
            std::fs::read_to_string(format!("/proc/{pid}/status")),
        ) else {
            std::thread::sleep(Duration::from_millis(20));
            continue;
        };
        assert_ne!(self_net, child_net, "worker 必须运行在独立的网络命名空间里");
        let ifaces: Vec<&str> = devs.lines().skip(2).filter_map(|l| l.split(':').next()).map(str::trim).collect();
        assert_eq!(ifaces, vec!["lo"], "worker 的网络命名空间里只应有 lo，实际: {ifaces:?}");
        let field = |key: &str| {
            status
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1))
                .map(str::to_string)
        };
        assert_eq!(field("Seccomp:").as_deref(), Some("2"), "worker 必须启用 seccomp 过滤器");
        assert_eq!(field("NoNewPrivs:").as_deref(), Some("1"), "worker 必须启用 no_new_privs");
        eprintln!("p2_sandbox: aid={aid} pid={pid} netns={child_net:?} ifaces={ifaces:?} seccomp=2 no_new_privs=1");
        return;
    }
    panic!("aid={aid} 在 5 秒内没有观察到可检查的沙箱进程");
}

#[test]
#[ignore = "需要真实上游与特权 aarch64 容器；运行命令见 docs/superpowers/plans/2026-12-18-rongos-p2-sandbox-deep-gate.md"]
fn p2_sandboxed_five_stage_workflow_survives_agentd_restart_with_real_upstream() {
    let upstream_url = env_required("P2_UPSTREAM_URL");
    let model = env_required("P2_UPSTREAM_MODEL");
    let api_key = env_required("P2_UPSTREAM_KEY");

    // checkpoint 根目录硬编码在 agentd 里，没有环境变量可改：清空它，本测试必须独占容器
    let _ = std::fs::remove_dir_all(CHECKPOINT_ROOT);
    std::fs::create_dir_all(CHECKPOINT_ROOT).expect("创建 checkpoint 根目录");

    // 运行目录必须在 /var/tmp：沙箱会给子进程挂空 tmpfs 盖住 /tmp
    let dir = PathBuf::from(format!("/var/tmp/rongos-p2-sbx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("创建运行目录");
    let log_dir = dir.join("logs");
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    let sock = dir.join("agentd.sock");
    let gw_sock = dir.join("gateway.sock");
    let ledger_path = dir.join("ledger.json");
    let proc_dir = dir.join("agents");
    let runtime_state = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);

    // 1. 真实 gateway（进程内线程；上游是真实模型）
    let gw_cfg = gateway::Config {
        provider: gateway::Provider::OpenAi,
        upstream_url,
        api_key: Some(api_key),
        model,
        probe: false,
        local_url: None,
    };
    let gw_sock_t = gw_sock.clone();
    let proc_dir_t = proc_dir.clone();
    let ledger_t = ledger_path.clone();
    std::thread::spawn(move || {
        let _ = gateway::run(&gw_sock_t, &proc_dir_t, &ledger_t, gw_cfg);
    });
    for _ in 0..50 {
        if gw_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(gw_sock.exists(), "gateway.sock 未就绪");

    // 2. 真实 agentd 子进程：沙箱 + cgroup
    let mut agentd = Agentd::start(&sock, &proc_dir, &runtime_state, &log_dir, &gw_sock);

    let worker_bin = target_bin("worker");
    assert!(
        Path::new(&worker_bin).is_file(),
        "缺少 worker 二进制 {worker_bin}（先 cargo build -p agent-worker --target aarch64-unknown-linux-musl）"
    );
    let worker_bundle = write_bundle(&dir, "p2-sbx-worker", &worker_bin);

    // 3. 真实 factoryd（LocalLibrongosClient）
    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    svc.proc_dir = proc_dir.clone();
    svc.gateway_ledger_path = ledger_path.clone();
    svc.worker_bundle_override = Some(worker_bundle);
    svc.actors = ActorDirectory::from_entries(vec![
        (1001, "dev-bob".into(), ActorRole::Developer),
        (1002, "arch-alice".into(), ActorRole::Architect),
        (1003, "ops-olive".into(), ActorRole::OpsEngineer),
    ])
    .unwrap();

    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
            id: "dept-sbx".into(),
            name: "沙箱验收部".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: abi::Quota { tokens: 10_000, ..abi::Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        })),
        FactoryResponse::Ok
    ));

    // 挂上退出等待线程；之后所有请求经共享服务进入
    let svc = Arc::new(Mutex::new(svc));
    svc.lock().unwrap().attach_watcher(&svc);
    let root = UdsCaller::root(None);
    let call = |caller: UdsCaller, req: FactoryRequest| svc.lock().unwrap().handle_uds(caller, req);
    let advance = |id: &str| call(root, FactoryRequest::WorkflowAdvance { id: id.to_string(), artifact: None });
    let approve = |caller: UdsCaller, id: &str| call(caller, FactoryRequest::WorkflowApproveGate { id: id.to_string() });
    let wait_exit = |id: &str, aid: abi::Aid| {
        for _ in 0..2400 {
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
        panic!("阶段 Agent aid={aid} 的退出状态在 120 秒内没有被 factoryd 记录");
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
            id: "wf-sbx-1".into(),
            space_id: "dept-sbx".into(),
            title: "五态全真闭环（沙箱 / 跨重启 / 真实上游）".into(),
            description: "流水线连通性验收：每个阶段只需用一句话回答，不要调用任何工具。".into(),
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
    assert_sandboxed(aid1);
    wait_exit("wf-sbx-1", aid1);
    assert_eq!(exit_code("wf-sbx-1", aid1), Some(0), "aid1 应正常退出");

    // Stage 2: ArchDesign (AiDesign, aid=2) -> 在真实推理途中触发 DEEP 深度挂起
    let aid2 = match advance("wf-sbx-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::ArchDesign);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Advance 到 ArchDesign 失败: {other:?}"),
    };
    // 等 worker 开始输出（真实模型已在流式返回），最多等 30 秒；随后立刻暂停
    for _ in 0..1500 {
        if librongos::logs(aid2, 5).map(|s| !s.trim().is_empty()).unwrap_or(false) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let running = librongos::info(aid2).expect("aid2 状态可读");
    assert!(running.pid.is_some(), "暂停前 aid={aid2} 应仍在运行（state={:?}）", running.state);
    assert_sandboxed(aid2);
    assert!(matches!(
        call(
            root,
            FactoryRequest::WorkflowPauseForGate {
                id: "wf-sbx-1".into(),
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

    // 跨 agentd 重启：kill -9 后用同样的环境拉起新进程
    let aid2_dir = Path::new(CHECKPOINT_ROOT).join(aid2.to_string());
    assert!(
        aid2_dir.join("checkpoint").is_file() && aid2_dir.join("entry.toml").is_file(),
        "DEEP 挂起应留下 checkpoint 与 entry.toml: {}",
        aid2_dir.display()
    );
    agentd.kill();
    assert!(librongos::info(aid2).is_err(), "agentd 已死，不应再有响应");
    agentd = Agentd::start(&sock, &proc_dir, &runtime_state, &log_dir, &gw_sock);
    let after = librongos::info(aid2).expect("重启后 agentd 应恢复该 Agent 的记录");
    assert!(
        after.state == (abi::AgentState::Suspended { deep: true }) && after.pid.is_none(),
        "重启后 aid={aid2} 应仍是 SUSPENDED deep=1 且无进程（state={:?}, pid={:?}）",
        after.state,
        after.pid
    );
    eprintln!("p2_sandbox: agentd restarted; aid={aid2} still SUSPENDED deep=1 pid=None");

    // 待审期间推进被拒
    let blocked = advance("wf-sbx-1");
    assert!(matches!(blocked, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{blocked:?}");

    // Developer 越权审批设计门禁 -> 强制 RBAC 拒绝 EPERM
    let dev = UdsCaller { uid: 1001, gid: 1001, pid: None };
    let arch = UdsCaller { uid: 1002, gid: 1002, pid: None };
    let ops = UdsCaller { uid: 1003, gid: 1003, pid: None };
    let dev_try = approve(dev, "wf-sbx-1");
    assert!(matches!(dev_try, FactoryResponse::Err { code, .. } if code == abi::EPERM));

    // Architect 审批（在重启后的 agentd 上）：只恢复，不推进
    let resumed = approve(arch, "wf-sbx-1");
    assert!(
        matches!(resumed, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::Running { aid } if aid == aid2)),
        "{resumed:?}"
    );
    wait_exit("wf-sbx-1", aid2);
    assert_eq!(exit_code("wf-sbx-1", aid2), Some(0), "aid2 应从 checkpoint 续跑后正常退出");
    let aid2_logs = librongos::logs(aid2, 200).unwrap_or_default();
    assert!(
        aid2_logs.contains("resumed from checkpoint"),
        "aid2 应经真实 checkpoint 续跑，日志:\n{aid2_logs}"
    );
    eprintln!("p2_sandbox: aid={aid2} resumed from checkpoint on the restarted agentd and exited 0");

    // 出口门禁：再次推进 -> 待审 -> Architect 审批 -> Stage 3 DevBuild (aid=3)
    let gated = advance("wf-sbx-1");
    assert!(
        matches!(gated, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid2)),
        "{gated:?}"
    );
    let aid3 = match approve(arch, "wf-sbx-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::DevBuild);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Architect 审批失败: {other:?}"),
    };
    wait_exit("wf-sbx-1", aid3);
    assert_eq!(exit_code("wf-sbx-1", aid3), Some(0));

    // Stage 4: QualityVerify (aid=4)
    let aid4 = match advance("wf-sbx-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::QualityVerify);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Stage 4 失败: {other:?}"),
    };
    wait_exit("wf-sbx-1", aid4);
    assert_eq!(exit_code("wf-sbx-1", aid4), Some(0));

    // Stage 5: OpsMaintain (aid=5) -> 运维门禁 -> OpsEngineer 审批 -> Completed
    let aid5 = match advance("wf-sbx-1") {
        FactoryResponse::Workflow(item) => {
            assert_eq!(item.current_stage, Stage::OpsMaintain);
            match item.status {
                WorkItemStatus::Running { aid } => aid,
                other => panic!("预期 Running: {other:?}"),
            }
        }
        other => panic!("Stage 5 失败: {other:?}"),
    };
    wait_exit("wf-sbx-1", aid5);
    assert_eq!(exit_code("wf-sbx-1", aid5), Some(0));

    let ops_gated = advance("wf-sbx-1");
    assert!(
        matches!(ops_gated, FactoryResponse::Workflow(ref item) if matches!(item.status, WorkItemStatus::AwaitingApproval { aid, .. } if aid == aid5)),
        "{ops_gated:?}"
    );
    let arch_try = approve(arch, "wf-sbx-1");
    assert!(matches!(arch_try, FactoryResponse::Err { code, .. } if code == abi::EPERM), "{arch_try:?}");
    let done = approve(ops, "wf-sbx-1");
    assert!(matches!(done, FactoryResponse::Workflow(ref item) if item.status == WorkItemStatus::Completed), "{done:?}");

    // 五个阶段都以"无工具调用的一轮真实回答"正常结束
    for aid in [aid1, aid2, aid3, aid4, aid5] {
        let logs = librongos::logs(aid, 200).unwrap_or_default();
        assert!(logs.contains("[worker] done"), "aid={aid} 应以无工具调用的一轮回答正常结束，日志:\n{logs}");
    }

    // 网关账本：真实模型的全部 Token 都归到 dept-sbx
    let snap = svc.lock().unwrap().efficiency_snapshot();
    assert_eq!(snap.completed_workflows, 1);
    let total = snap.tokens_by_space.get("dept-sbx").copied().unwrap_or(0);
    assert!(total > 0, "dept-sbx 应归集真实 Token: {:?}", snap.tokens_by_space);
    let view = factory_core::budget::read_budget_view(&ledger_path).expect("网关账本可读");
    assert_eq!(view.space_tokens.len(), 1, "全部 Token 应归到 dept-sbx: {:?}", view.space_tokens);
    assert_eq!(view.space_tokens.get("dept-sbx"), Some(&total));
    eprintln!("p2_sandbox: ledger dept-sbx tokens={total}");

    agentd.kill();
    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(CHECKPOINT_ROOT);
}
```

- [ ] **Step 2: 在 aarch64 容器里编译，零警告**

Run:

```bash
docker run --rm --platform linux/arm64 \
  -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w \
  rongos/build-arm64 sh -c \
  'rustup target add aarch64-unknown-linux-musl && cargo test -p agentd --target aarch64-unknown-linux-musl --offline --test p2_deep_gate_sandbox_restart --no-run 2>&1 | grep -E "^(warning|error)|Finished|Executable"'
```

Expected: 恰好一行 `Finished …`、一行 `Executable …p2_deep_gate_sandbox_restart…`，没有 `warning` 或 `error` 行。（`grep` 过滤只是为了压短输出；编译失败时把完整输出打出来看。）

- [ ] **Step 3: 跑常规门禁，确认不受影响**

Run: `make test-cargo`

Expected: 退出码 0；`test result` 汇总里 0 failed，ignored 计数为 3（基线 2 + 本测试 1）；`p2_workflow_deep_gate` 仍通过。

- [ ] **Step 4: 提交**

```bash
git add agentd/tests/p2_deep_gate_sandbox_restart.rs
git commit -m "test(agentd): add the sandboxed deep-gate test with a real agentd restart"
```

**评审后修订（2026-12-18）**：任务级评审提出 2 条 Important、5 条 Minor，控制者逐条裁定为"修"。实现与上面 Step 1 的代码块在以下 7 处不同，以 `agentd/tests/p2_deep_gate_sandbox_restart.rs` 为准：

1. 开头要求环境变量 `P2_ALLOW_CHECKPOINT_WIPE=1`，否则 panic（测试会清空硬编码的 `/var/lib/rongos/agents`，防止在非独占环境误删真实检查点）；Task 2 的门禁命令相应加了 `-e P2_ALLOW_CHECKPOINT_WIPE=1`。
2. 证据行增加 `p2_sandbox: upstream=<URL> model=<模型名>`。
3. 沙箱采样：`aid=2` 的采样挪到等输出之前；审批恢复后对续跑的 `aid=2` 再采样一次；`aid=3` / `aid=4` / `aid=5` 各采样一次。
4. 暂停前一刻复查 pid 仍在且日志里没有 `[worker] done`，不满足时以"模型答得太快，未能构造在途挂起"的专用信息失败。
5. DEEP 挂起失败信息区分 `Suspended{deep:false}`（5 秒内没等到 worker 响应 SIGUSR1，退化为浅挂起）。
6. "无工具调用"改成真断言：日志不含 `[worker step=`，且含 `[worker] done steps=1 `。
7. 账本对账补 `sum(used_by_aid) == total`（查出未归到空间的用量）。

没有采纳的一条建议：给真实模型的流式加节流代理来把暂停窗口做成确定性。那会在网关与模型之间插入非模型组件，改变这条门禁"上游是真实模型"的含义，超出已确认的设计；残余竞态保留在"残余风险"里。

---

### Task 2: 在特权 aarch64 容器里跑门禁并存档（控制者执行，不派实现者）

**Files:**
- Create: `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log`

**Interfaces:**
- Consumes：Task 1 的测试文件；本机 ollama 的 `qwen4:latest`；镜像 `rongos/build-arm64`。
- Produces：门禁日志（带 `commit=` / `tree=` / `date=` / `docker_server=` / `image=` / `upstream_model=` / `command:` 头、完整输出、`exit=` 行）；实测结论（通过，或失败的逐条原因）。

- [ ] **Step 1: 预热模型**

35 GB 的模型首次加载可能超过网关单次调用 60 秒上限，先在宿主侧把它加载进来并保持：

```bash
curl -sS -m 900 http://127.0.0.1:11434/api/generate \
  -d '{"model":"qwen4:latest","prompt":"hi","stream":false,"keep_alive":"60m"}'
```

Expected: 返回的 JSON 里 `"done":true`。`ollama ps` 能看到 `qwen4:latest`。

- [ ] **Step 2: 跑门禁并写日志**

```bash
LOG=docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log
{
  echo "# P2 门禁 2：沙箱 / 跨 agentd 重启 / 真实上游（特权 aarch64 容器，2026-12-18）"
  echo "commit=$(git rev-parse --short HEAD)"
  echo "tree=$(git rev-parse --short 'HEAD^{tree}')"
  echo "date=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "docker_server=$(docker version --format '{{.Server.Version}}')"
  echo "image=$(docker image inspect rongos/build-arm64 --format '{{.Id}}')"
  echo "upstream_model=qwen4:latest"
  echo "command: docker run --rm --privileged --cgroupns=host --platform linux/arm64 -v \$PWD:/w -v \$HOME/.cargo/registry:/usr/local/cargo/registry -w /w -e P2_UPSTREAM_URL=http://host.docker.internal:11434/v1/chat/completions -e P2_UPSTREAM_MODEL=qwen4:latest -e P2_UPSTREAM_KEY=ollama -e P2_ALLOW_CHECKPOINT_WIPE=1 rongos/build-arm64 sh -c 'rustup target add aarch64-unknown-linux-musl && cargo build -p agent-worker --target aarch64-unknown-linux-musl --offline && cargo test -p agentd --target aarch64-unknown-linux-musl --offline --test p2_deep_gate_sandbox_restart -- --ignored --nocapture --test-threads=1'"
} > "$LOG"
docker run --rm --privileged --cgroupns=host --platform linux/arm64 \
  -v "$PWD:/w" -v "$HOME/.cargo/registry:/usr/local/cargo/registry" -w /w \
  -e P2_UPSTREAM_URL=http://host.docker.internal:11434/v1/chat/completions \
  -e P2_UPSTREAM_MODEL=qwen4:latest \
  -e P2_UPSTREAM_KEY=ollama \
  -e P2_ALLOW_CHECKPOINT_WIPE=1 \
  rongos/build-arm64 sh -c \
  'rustup target add aarch64-unknown-linux-musl && cargo build -p agent-worker --target aarch64-unknown-linux-musl --offline && cargo test -p agentd --target aarch64-unknown-linux-musl --offline --test p2_deep_gate_sandbox_restart -- --ignored --nocapture --test-threads=1' \
  > /tmp/p2-sandbox-gate.out 2>&1
code=$?
cat /tmp/p2-sandbox-gate.out >> "$LOG"
echo "exit=$code" >> "$LOG"
echo "exit=$code"
tail -40 /tmp/p2-sandbox-gate.out
```

`code=$?` 必须紧跟在 `docker run` 之后取它的退出码，写进日志的 `exit=` 就是这个值。

Expected: 输出里有三行 `p2_sandbox:` 证据（两次沙箱检查、一次跨重启、一次账本），`test result: ok. 1 passed; 0 failed; 0 ignored`，`exit=0`。

- [ ] **Step 3: 失败时的处理**

门禁失败时把完整输出留在日志里，不改写、不删除。判因并按下面三类处理：

1. 测试代码本身的问题（等待窗口、断言写错）→ 回到 Task 1 的实现者修，修复轮重新跑 Step 2，日志追加新一次运行。
2. 环境或模型行为（模型不按提示行事、模型流式停顿超过 agentd 的 5 秒 DEEP 挂起时限、cgroup 不可用）→ 由控制者裁定（换已安装的模型、调整等待），在台账里记 `Ruling:`，如实写进文档。
3. agentd / factoryd / worker / gateway 的生产缺陷 → 停下来报告，不在本计划内修。

- [ ] **Step 4: 提交**

```bash
git add docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log
git commit -m "test(agentd): archive the sandboxed deep-gate run"
```

---

### Task 3: 文档（控制者执行，不派实现者）

**Files:**
- Modify: `docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md`
- Modify: `docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md`

**Interfaces:**
- Consumes：Task 2 的实测结果与日志路径。
- Produces：路线图 P2 门禁 2 的复测结论；审计报告 10.8 第 5 项的状态与新增章节；`mcp_stdio` open item 的书面记录。

- [ ] **Step 1: 更新路线图**

在 P2 门禁 2 处按实测结果写"复测（2026-12-18）"行：哪些字面条件达成、哪些没有；只写 Task 2 实测到的内容。没测的（真实需求场景、P2-1 MCP）保持原状。

- [ ] **Step 2: 更新审计报告**

10.8 第 5 项标记为已补并指向新章节；新增 `10.15 P2 沙箱 / 跨 agentd 重启 / 真实上游实测（2026-12-18）`：命令、结果、证明了什么、没证明什么、残余风险。单独记一条 open item：`agentd/tests/p2_factory_real_mcp.rs` 注册 `ToolTransport::McpStdio`，与"测试用工具插件一律 `mcp_http` + 不可达 URL"的约束冲突，本轮未动，待用户裁定。

- [ ] **Step 3: 提交**

```bash
git add docs/superpowers/plans/2026-12-17-rongos-app-production-roadmap.md docs/superpowers/audits/2026-12-17-rongos-app-layer-production-readiness-audit.md
git commit -m "docs: record the P2 sandbox deep-gate run"
```

---

## 完成定义

- `agentd/tests/p2_deep_gate_sandbox_restart.rs` 已提交；aarch64 编译零警告；`make test-cargo` 退出码 0、0 failed、ignored 为 3。
- `docs/superpowers/audits/evidence/p2-sandbox-deep-gate-2026-12-18.log` 已存档，含完整命令与输出；通过则 `exit=0`，失败则保留失败输出与判因。
- 路线图与审计报告按实测结果更新；`mcp_stdio` open item 已书面记录。
- 生产代码零改动。

## 残余风险（写进文档，不在本计划内消除）

1. 真实模型不确定：可能不按"不调用工具"的提示行事（12 步后以 1 退出），也可能在 5 秒内既不产出 chunk 也不回到循环顶部，使 agentd 的 DEEP 挂起退化为浅挂起。两种都会让门禁失败，失败即如实记录。
2. 网关单次调用总时限 60 秒；靠预热与"一句话回答"压住，长回答会超时。
3. checkpoint 根目录硬编码，测试会清空 `/var/lib/rongos/agents`；门禁必须在独占容器里跑，不能与别的 agentd 实例并存。
4. 门禁依赖 `--cgroupns=host`；换 Docker 运行时或去掉该参数后 cgroup 步骤会失败。
5. 账本断言只要求 `total > 0` 且全部归到 `dept-sbx`，不校验具体数值（真实模型的 token 数不可预先确定）。
6. 只在 aarch64 上实测；x86_64 在 Rosetta 下 seccomp 不可用，这条门禁没有 x86_64 覆盖。
