//! P2 收口集成测试（零 Mock，C3 后）：
//! 真实 agentd + 真实 gateway + 真实 factoryd (LocalLibrongosClient) + 真实 agents/worker 二进制：
//! 1. WorkflowCreate 启动 ProjectMgmt (AiReq, aid=1) -> 正常退出 -> factoryd 等待线程记录退出状态
//! 2. WorkflowAdvance 推进至 ArchDesign (AiDesign, aid=2) -> 在途调用 WorkflowPauseForGate
//!    -> 触发真实 SIGUSR1 DEEP 挂起 -> 验证 agentd 状态变为 SUSPENDED deep=1 且 pid=None（进程已释放）
//! 3. 待审期间推进被拒（EINVAL）；Developer 尝试审批设计门禁 -> 强制 RBAC 拒绝 EPERM
//! 4. Architect 审批 -> 触发真实 librongos::resume(aid=2) 跨进程 checkpoint 续跑，只恢复不推进
//! 5. aid=2 正常退出后再次推进 -> 出口门禁 AwaitingApproval -> Architect 审批 -> DevBuild (aid=3)
//! 6. 逐阶段正常退出后推进：QualityVerify (aid=4) -> OpsMaintain (aid=5) -> 运维门禁 -> OpsEngineer 审批 -> Completed
//! 7. 校验全部 5 个阶段真实 worker 均成功运行、gateway 按空间精确归集全部 5 态 Token

mod common;

use common::{boot_server, write_bundle};
use factory_core::governance::ActorRole;
use factory_core::roles::Stage;
use factory_core::runtime::LocalLibrongosClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::WorkItemStatus;
use factoryd::{auth::ActorDirectory, cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn target_bin(name: &str) -> String {
    #[cfg(target_arch = "aarch64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug/");
    #[cfg(target_arch = "x86_64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/");
    format!("{dir}{name}")
}

fn read_http_req(s: &mut std::net::TcpStream) -> String {
    let mut buf = [0u8; 4096];
    let mut got = Vec::new();
    let mut hdr_end = None;
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    hdr_end = Some(pos + 4);
                    break;
                }
            }
        }
    }
    let Some(end) = hdr_end else { return String::new() };
    let hdrs = String::from_utf8_lossy(&got[..end]).into_owned();
    let cl = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while got.len() < end + cl {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned()
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux musl worker artifacts and deep suspend runtime")]
fn p2_real_five_stage_workflow_with_deep_suspend_resume_gate() {
    let dir = std::env::temp_dir().join(format!("rongos-p2-wf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_dir = dir.join("logs");
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();

    // 1. 本地 OpenAI SSE 测试服务端：第 2 次请求（ArchDesign 首轮）慢速流式响应，留足窗口触发真实 SIGUSR1 DEEP 挂起
    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_srv = call_count.clone();
    let oai_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in oai_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _body = read_http_req(&mut s);
            let n = call_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 2 {
                // ArchDesign 首次推理：分片慢速输出，确保在途收到 SIGUSR1 触发 cancel + DEEP checkpoint_suspend
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                if s.write_all(hdr.as_bytes()).is_err() {
                    continue;
                }
                for _ in 0..30 {
                    let chunk = "data: {\"choices\":[{\"delta\":{\"content\":\".\"}}]}\n\n";
                    if s.write_all(chunk.as_bytes()).is_err() {
                        break;
                    }
                    let _ = s.flush();
                    std::thread::sleep(Duration::from_millis(100));
                }
                let _ = s.write_all(b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5}}\n\ndata: [DONE]\n\n");
            } else {
                let sse = "data: {\"choices\":[{\"delta\":{\"content\":\"stage ok\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":8}}\n\ndata: [DONE]\n\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                    sse.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });

    // 2. 启动真实 agentd + 真实 gateway
    let sock = dir.join("agentd.sock");
    let gw_sock = dir.join("gateway.sock");
    let ledger_path = dir.join("ledger.json");
    let proc_dir = dir.join("agents");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
    std::env::set_var("RONGOS_AGENT_LOG_DIR", &log_dir);
    std::env::set_var("RONGOS_RUNTIME_STATE", dir.join("agentd-runtime.json"));
    boot_server(&dir);

    let gw_cfg = gateway::Config {
        provider: gateway::Provider::OpenAi,
        upstream_url: format!("http://127.0.0.1:{oai_port}/v1/chat/completions"),
        api_key: Some("p2-wf-key".into()),
        model: "deepseek-chat".into(),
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

    let worker_bin = target_bin("worker");
    let worker_bundle = write_bundle(&dir, "p2-wf-worker", &worker_bin);

    // 3. 初始化真实 factoryd（LocalLibrongosClient）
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
            id: "dept-wf".into(),
            name: "五态验收部".into(),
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

    // 待审期间推进被拒
    let blocked = advance("wf-real-1");
    assert!(matches!(blocked, FactoryResponse::Err { code, .. } if code == abi::EINVAL), "{blocked:?}");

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
    // This legacy, single-identity gateway has no managed live projection.
    // Verify the actual durable charges independently, never feed them to admission.
    assert_eq!(snap.usage.status, factory_core::budget::UsageStatus::Unavailable);
    assert!(snap.tokens_by_space.is_empty());
    let charges = gateway::ledger::load(&ledger_path).space_tokens;
    assert_eq!(snap.completed_workflows, 1);
    assert!(
        charges.get("dept-wf").copied().unwrap_or(0) >= 100,
        "dept-wf 应归集全部 5 态真实 Token: {:?}",
        charges
    );

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
