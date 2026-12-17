//! H1 回归：状态损坏拒绝启动、持久化失败即停、授权与审计列表跨重启保留、监视线程重接。

use factory_core::governance::{Action, ActorRole};
use factory_core::roles::RoleKind;
use factory_core::roles::Stage;
use factory_core::runtime::{MockRuntimeClient, RuntimeClient};
use factory_core::space::{Space, SpaceKind};
use factory_core::tickets::TicketParty;
use factory_core::wal::{FactoryStateSnapshot, ToolGrantRecord};
use factory_core::workflow::{AgentExit, WorkItem, WorkItemStatus};
use factory_toolbus::proxy::AUDIT_MEM_CAP;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 跨“重启”共享的底座替身：真实世界里 agentd 的 aid 不会因 factoryd 重启而重来，
/// 所以同一个 `MockRuntimeClient` 要活过所有 `boot`。
/// 第二个字段为 true 时 `spawn` 返回 aid 0（底座出故障；真实 agentd 从 1 开始分配）。
/// 第三个字段是等待故障注入与调用记录，见 `WaitState`。
#[derive(Clone, Default)]
struct SharedRuntime(Arc<MockRuntimeClient>, bool, Arc<Mutex<WaitState>>);

/// `queued`：每个 aid 接下来要依次返回的 `wait` 错误，非空时 `wait` 先弹出一条 `Err`，
/// 空了才委托给 `MockRuntimeClient`（阻塞到该 aid 退出）。
/// `callers`：每个调用过 `wait` 的线程各记一次，用来断言终局错误没有被重试。
#[derive(Default)]
struct WaitState {
    queued: BTreeMap<u32, Vec<String>>,
    callers: Vec<std::thread::ThreadId>,
}

impl SharedRuntime {
    #[allow(dead_code)]
    fn exit(&self, aid: u32, code: i32) {
        self.0.exit(aid, code)
    }

    /// 给 `aid` 排上接下来依次返回的 `wait` 错误。
    fn fail_waits(&self, aid: u32, errs: Vec<String>) {
        self.2.lock().unwrap().queued.entry(aid).or_default().extend(errs);
    }

    /// 每个调用过 `wait` 的线程各调了几次。
    fn wait_calls_by_thread(&self) -> std::collections::HashMap<std::thread::ThreadId, usize> {
        let st = self.2.lock().unwrap();
        let mut counts = std::collections::HashMap::new();
        for id in &st.callers {
            *counts.entry(*id).or_insert(0) += 1;
        }
        counts
    }

    /// `spawn` 一律返回 aid 0 的底座。
    fn spawning_zero_aid() -> Self {
        Self(Arc::new(MockRuntimeClient::default()), true, Arc::new(Mutex::new(WaitState::default())))
    }
}

impl RuntimeClient for SharedRuntime {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<u32, String> {
        if self.1 {
            return Ok(0);
        }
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
        // 先看排队的错误；委托给底座替身之前必须放开这把锁，否则阻塞中的等待线程会卡住 `fail_waits`。
        let queued = {
            let mut st = self.2.lock().unwrap();
            st.callers.push(std::thread::current().id());
            st.queued.get_mut(&aid).filter(|errs| !errs.is_empty()).map(|errs| errs.remove(0))
        };
        if let Some(msg) = queued {
            return Err(msg);
        }
        self.0.wait(aid)
    }
}

#[allow(dead_code)]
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

#[allow(dead_code)]
fn boot(dir: &Path, runtime: &SharedRuntime) -> Svc {
    let svc = Arc::new(Mutex::new(new_service(dir, runtime).expect("状态可加载")));
    svc.lock().unwrap().attach_watcher(&svc);
    svc
}

/// 以 root 身份（Admin）走 UDS 入口发一个请求。
#[allow(dead_code)]
fn call(svc: &Svc, req: FactoryRequest) -> FactoryResponse {
    svc.lock()
        .unwrap()
        .handle_uds(UdsCaller { uid: 0, gid: 0, pid: None }, req)
}

#[allow(dead_code)]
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

#[allow(dead_code)]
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
    assert!(!src.contains("let _ = self.audit_log.append"), "审计写入错误不得被吞");
    for (name, needle) in [
        ("persist_wal", "self.persist_wal("),
        ("wal_append", "self.wal_append("),
        ("record_audit", "self.record_audit("),
        ("audit_log.append", "self.audit_log.append("),
    ] {
        let total = src.matches(needle).count();
        let handled = src.lines().filter(|l| l.contains(needle) && l.contains("if let Err(")).count();
        assert!(total > 0, "{name} 应有调用点");
        assert_eq!(handled, total, "{name} 的每一处调用都必须与 if let Err( 在同一行");
    }
    // WAL 只能经 wal_append 写：直接调用点的个数钉死，新增直写会让这里失败。
    assert_eq!(src.matches("self.wal.append(").count(), 1, "WAL 追加只能经 wal_append 这一处");
    assert_eq!(src.matches("self.wal.compact(").count(), 0, "daemon 不得直接触发压缩");
}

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
    let wal_text = std::fs::read_to_string(dir.join("factory.state.wal.jsonl")).unwrap();
    let revoke = format!("\"ToolRevoke\":{{\"aid\":{aid}}}");
    assert!(wal_text.contains(&revoke), "撤销必须落进 WAL: {wal_text}");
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

#[test]
fn the_record_that_triggers_compaction_survives_a_restart() {
    let dir = tmp("compact-order");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    // daemon 的压缩阈值是 32：第 32 条记录触发压缩，第 33 条落在清空后的 WAL 里。
    for i in 0..33 {
        let resp = call(&svc, FactoryRequest::SpaceCreate(space(&format!("dept-{i}"))));
        assert!(matches!(resp, FactoryResponse::Ok), "第 {i} 条必须成功: {resp:?}");
    }
    drop(svc);

    let svc = boot(&dir, &rt);
    let spaces = match call(&svc, FactoryRequest::SpaceList) {
        FactoryResponse::Spaces(spaces) => spaces,
        other => panic!("预期 Spaces，得到 {other:?}"),
    };
    assert_eq!(spaces.len(), 33, "触发压缩的那条记录重启后必须仍在");
    assert!(spaces.iter().any(|s| s.id == "dept-32"));
}

#[test]
fn grants_are_restored_for_an_awaiting_approval_stage_unless_its_agent_already_exited() {
    let exit_of = |aid: u32| Some(AgentExit { aid, code: Some(0), signal: None, reason: abi::ExitReason::Normal });
    for (label, last_exit, expect) in [
        ("未记录退出", None, true),
        ("已记录该 aid 的退出", exit_of(5), false),
        ("记录的是另一个 aid 的退出", exit_of(4), true),
    ] {
        let dir = tmp("grants-awaiting");
        let mut snap = FactoryStateSnapshot::default();
        snap.workflows
            .create(WorkItem {
                id: "wf-gate".into(),
                space_id: "dept-1".into(),
                title: "t".into(),
                description: "d".into(),
                workspace: "/w".into(),
                line: "main".into(),
                current_stage: Stage::ArchDesign,
                status: WorkItemStatus::AwaitingApproval { aid: 5, gate_reason: "架构评审".into() },
                created_at_ms: 0,
                completed_at_ms: None,
                artifacts: BTreeMap::new(),
                history: vec![],
                last_exit,
            })
            .unwrap();
        snap.tool_grants.insert(5, ToolGrantRecord { slots: vec![], workspace: PathBuf::from("/w") });
        std::fs::write(dir.join("factory.state.json"), serde_json::to_vec(&snap).unwrap()).unwrap();

        let svc = new_service(&dir, &SharedRuntime::default()).expect("状态可加载");
        assert_eq!(svc.proxy.grants.contains_key(&5), expect, "{label}");
    }
}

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

/// 底座暂时连不上（agentd 还没起、socket 抖动）时等待线程必须重试，不能被悄悄丢掉。
#[test]
fn a_re_attached_watcher_survives_a_temporarily_unreachable_runtime() {
    let dir = tmp("wait-retry");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let aid = running_aid(call(&svc, workflow_create("wf-1", &ws)));
    drop(svc); // 模拟重启

    rt.fail_waits(aid, vec!["Io(\"Connection refused (os error 61)\")".into(); 2]);
    let svc = boot(&dir, &rt);
    svc.lock().unwrap().resume_watchers();
    rt.exit(aid, 0);

    let mut recorded = false;
    for _ in 0..40 {
        if svc.lock().unwrap().workflows.get("wf-1").and_then(|w| w.last_exit).is_some_and(|e| e.aid == aid) {
            recorded = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(recorded, "底座暂时不可达后，等待线程必须重试并记录退出");
}

/// 底座明确回答查无此 Agent 是终局错误：等待线程放弃并打印日志，工单不变。
#[test]
fn a_watcher_gives_up_when_the_agent_is_gone() {
    let dir = tmp("wait-gone");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    assert!(matches!(call(&svc, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let aid = running_aid(call(&svc, workflow_create("wf-1", &ws)));
    drop(svc);

    // 排两条：旧服务的等待线程与重接后的等待线程各取一条，两者都拿到终局错误。
    // （旧线程可能还没走到 `wait` 就被排上了队列，所以不能只排一条。）
    rt.fail_waits(aid, vec!["NoSuchAgent".into(); 2]);
    let svc = boot(&dir, &rt);
    svc.lock().unwrap().resume_watchers();
    rt.exit(aid, 0); // 旧服务的等待线程升级弱引用失败后直接返回
    // 睡 1 秒：若终局错误被拿来重试，第 2、3 次调用会在 200ms、600ms 后出现。
    std::thread::sleep(Duration::from_millis(1000));
    let g = svc.lock().unwrap();
    assert!(g.workflows.get("wf-1").and_then(|w| w.last_exit).is_none(), "查无此 Agent 是终局错误，不得重试");
    assert!(!g.is_halted());

    // 每个等待线程只调用一次 `wait`：旧线程取走一条终局错误或早已阻塞在替身里，新线程取走一条后放弃。
    let calls = rt.wait_calls_by_thread();
    assert!(!calls.is_empty(), "重接后的等待线程必须调用过 wait");
    for (thread, n) in &calls {
        assert_eq!(*n, 1, "终局错误不得重试：线程 {thread:?} 调用了 {n} 次 wait");
    }
}

/// 停机后等待线程不得再写：停机那次请求的内存变更没有落盘，不能被后来的写入带进快照。
#[test]
fn a_watcher_does_not_write_after_a_halt() {
    let dir = tmp("halt-nowrite");
    let ws = dir.join("workspaces").join("wf");
    let rt = SharedRuntime::default();
    let svc = boot(&dir, &rt);
    // daemon 的压缩阈值是 32：先落 31 条（29 个空间 + 授权 + 工单），等待线程那条就是第 32 条。
    for i in 0..29 {
        let resp = call(&svc, FactoryRequest::SpaceCreate(space(&format!("dept-{i}"))));
        assert!(matches!(resp, FactoryResponse::Ok), "第 {i} 条必须成功: {resp:?}");
    }
    let aid = running_aid(call(&svc, workflow_create("wf-1", &ws)));
    let wal_path = dir.join("factory.state.wal.jsonl");
    assert_eq!(
        std::fs::read_to_string(&wal_path).unwrap().lines().count(),
        31,
        "等待线程的那条记录必须是第 32 条并触发压缩"
    );

    // 让 WAL 暂时写不进去：这次请求停机，内存领先磁盘。
    std::fs::remove_file(&wal_path).unwrap();
    std::fs::create_dir(&wal_path).unwrap();
    let resp = call(
        &svc,
        FactoryRequest::TicketOpen {
            id: "t-1".into(),
            space_id: "dept-1".into(),
            reporter: "bob".into(),
            reporter_party: TicketParty::EndUser,
            title: "t".into(),
            detail: "d".into(),
        },
    );
    assert_eq!(err_code(&resp), abi::EIO, "WAL 写失败必须返回 EIO: {resp:?}");
    assert!(svc.lock().unwrap().is_halted());

    // WAL 路径重新可用：等待线程此时醒来，不得再写任何东西。
    std::fs::remove_dir(&wal_path).unwrap();
    rt.exit(aid, 0);
    std::thread::sleep(Duration::from_millis(300));

    let g = svc.lock().unwrap();
    assert!(g.workflows.get("wf-1").and_then(|w| w.last_exit).is_none(), "停机后等待线程不得写工单");
    let snap = std::fs::read_to_string(dir.join("factory.state.json")).unwrap_or_default();
    assert!(!snap.contains("t-1"), "停机那次请求的内存变更不得被带进快照: {snap}");
    let wal = std::fs::read_to_string(&wal_path).unwrap_or_default();
    assert!(!wal.contains("WorkflowRecordExit"), "停机后等待线程不得写 WAL: {wal}");
}
