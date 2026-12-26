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
#[ignore = "需要真实上游与特权 Linux aarch64 容器；运行命令见 docs/superpowers/plans/2026-12-18-rongos-p2-sandbox-deep-gate.md"]
fn p2_sandboxed_five_stage_workflow_survives_agentd_restart_with_real_upstream() {
    let upstream_url = env_required("P2_UPSTREAM_URL");
    let model = env_required("P2_UPSTREAM_MODEL");
    let api_key = env_required("P2_UPSTREAM_KEY");

    // 本测试会清空硬编码的 checkpoint 根目录：必须由门禁命令显式确认在独占容器里运行
    assert_eq!(
        std::env::var("P2_ALLOW_CHECKPOINT_WIPE").ok().as_deref(),
        Some("1"),
        "本测试会清空 {CHECKPOINT_ROOT}，必须在独占容器里运行并设 P2_ALLOW_CHECKPOINT_WIPE=1"
    );
    eprintln!("p2_sandbox: upstream={upstream_url} model={model}");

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
        local_model: None,
        route: gateway::route::Route::RemoteOnly,
        remote_configured: true,
        embedding_url: None,
        embedding_model: None,
        model_aliased: false,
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
    assert_sandboxed(aid2);
    // 等 worker 开始输出（真实模型已在流式返回），最多等 30 秒；随后立刻暂停
    for _ in 0..1500 {
        if librongos::logs(aid2, 5).map(|s| !s.trim().is_empty()).unwrap_or(false) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // 暂停前一刻复查：模型可能已经答完，此时失败原因是"没能在途构造挂起"，不是挂起本身
    let running = librongos::info(aid2).expect("aid2 状态可读");
    let logs_now = librongos::logs(aid2, 5).unwrap_or_default();
    assert!(
        running.pid.is_some() && !logs_now.contains("[worker] done"),
        "模型答得太快，aid={aid2} 已不在推理途中，未能构造在途挂起（state={:?}）",
        running.state
    );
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
    if !deeply_suspended {
        let state = librongos::info(aid2).ok().map(|i| i.state);
        panic!("aid={aid2} 应真实进入 SUSPENDED deep=1 且释放进程（当前 state={state:?}；Suspended{{deep:false}} 表示 5 秒内没等到 worker 响应 SIGUSR1，退化成了浅挂起）");
    }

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
    // 续跑进程由重启后的 agentd 拉起，同样必须在沙箱里
    assert_sandboxed(aid2);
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
    assert_sandboxed(aid3);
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
    assert_sandboxed(aid4);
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
    assert_sandboxed(aid5);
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
        assert!(!logs.contains("[worker step="), "aid={aid} 不应调用任何工具，日志:\n{logs}");
        assert!(logs.contains("[worker] done steps=1 "), "aid={aid} 应以一轮无工具调用的回答正常结束，日志:\n{logs}");
    }

    // 网关账本：真实模型的全部 Token 都归到 dept-sbx
    let snap = svc.lock().unwrap().efficiency_snapshot();
    // This legacy, single-identity gateway has no managed live projection.
    // Verify the actual durable charges independently, never feed them to admission.
    assert_eq!(snap.usage.status, factory_core::budget::UsageStatus::Unavailable);
    assert!(snap.tokens_by_space.is_empty());
    let charges = gateway::ledger::load(&ledger_path).space_tokens;
    assert_eq!(snap.completed_workflows, 1);
    let total = charges.get("dept-sbx").copied().unwrap_or(0);
    assert!(total > 0, "dept-sbx 应归集真实 Token: {:?}", charges);
    let view = factory_core::budget::read_budget_view(&ledger_path).expect("网关账本可读");
    assert_eq!(view.space_tokens.len(), 1, "全部 Token 应归到 dept-sbx: {:?}", view.space_tokens);
    assert_eq!(view.space_tokens.get("dept-sbx"), Some(&total));
    assert_eq!(
        view.used_by_aid.values().sum::<u64>(),
        total,
        "每个 Agent 的用量都应归到 dept-sbx（aid → 用量: {:?}）",
        view.used_by_aid
    );
    eprintln!("p2_sandbox: ledger dept-sbx tokens={total}");

    agentd.kill();
    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(CHECKPOINT_ROOT);
}
