//! H1 真实进程回归：拉起真实 factoryd，用 SIGKILL 打断，再重启核对恢复。

use abi::{AgentInfo, AgentState, ExitReason, ExitStatus, Request, Response};
use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::governance::ActorRole;
use factory_core::runtime::RuntimeClient;
use factory_core::tickets::{TicketParty, TicketStatus};
use factory_core::workflow::WorkItemStatus;
use factoryd::auth::{ActorDirectory, TokenStore};
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

mod common;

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
    spawn_factoryd_with(dir, None)
}

/// `metrics_addr` 非空时同时拉起 HTTP 门户（`RONGOS_FACTORY_METRICS_ADDR`）；为空时不启动。
fn spawn_factoryd_with(dir: &Path, metrics_addr: Option<&str>) -> Child {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        // 非 root：登记当前 uid 为 admin；root 时 uid 0 自带 Admin，不需要表。
        std::fs::write(
            dir.join("actors.toml"),
            format!("[[actor]]\nuid = {uid}\nname = \"h1-test\"\nrole = \"admin\"\n"),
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

#[allow(dead_code)]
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

#[allow(dead_code)]
fn call(dir: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = UnixStream::connect(sock_path(dir)).expect("连接 factoryd");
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

/// 10.1 夹具运行时不真的拉起 Agent。
struct FixtureRuntime;

impl RuntimeClient for FixtureRuntime {
    fn spawn(&self, _spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        Ok(1)
    }
    fn suspend(&self, _aid: abi::Aid, _deep: bool) -> Result<(), String> {
        Ok(())
    }
    fn resume(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn kill_tree(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn info(&self, _aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        Err("n/a".into())
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(vec![])
    }
    fn logs(&self, _aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        Ok(String::new())
    }
    fn wait(&self, _aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        Err("n/a".into())
    }
}

/// 10.1 夹具：真实 factoryd 启动前，在同一状态目录预置空间 `seed-space` 与一条现行构建链
/// （四类通过报告 + `BuildPass`），使随后的「旧资产补录 + `AssetPromote`」能过报告闸门。
/// 只补前置数据，不改晋升与恢复断言。
fn seed_build_fixture(dir: &Path) -> (String, Vec<String>) {
    let mut svc = FactoryService::new(
        FixtureRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("夹具状态目录可加载");
    svc.actors = ActorDirectory::from_entries(vec![
        (1001, "fx-author".into(), ActorRole::Architect),
        (1003, "fx-reviewer".into(), ActorRole::Architect),
    ])
    .unwrap();
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space("seed-space"))),
        FactoryResponse::Ok
    ));
    let mut chain = |role: common::Role, req: FactoryRequest| match role {
        common::Role::Author => svc.handle_uds(UdsCaller { uid: 1001, gid: 1001, pid: None }, req),
        common::Role::Reviewer => svc.handle_uds(UdsCaller { uid: 1003, gid: 1003, pid: None }, req),
    };
    common::seed_build_chain(&mut chain, "seed-space", common::FIXTURE_DIGEST, "h1")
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
    // 10.1 夹具：旧资产晋升须补录三要件并过报告闸门（构建 + 四类通过报告）——先预置构建链
    let (build_id, reports) = seed_build_fixture(&dir);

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
        space_id: String::new(),
        shared_verified: false,
        tags: vec![],
    };
    assert!(matches!(call(&dir, FactoryRequest::AssetRegister(asset)), FactoryResponse::Asset(_)));
    let supplement = common::legacy_supplement_request(
        "seed-space",
        "comp-a",
        common::FIXTURE_DIGEST,
        &build_id,
        &reports,
    );
    assert!(matches!(call(&dir, supplement), FactoryResponse::MarketLegacySupplement(_)));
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
    // 审计列表必须在其它恢复核对之前读：每个带 RBAC 动作的请求（读请求走 MetricsRead）
    // 都会追加一条审计，先读才能让“重载的条目 + 本次 AuditList 自己的一条”成立。
    let audits_after = audits(call(&dir, FactoryRequest::AuditList));
    assert_eq!(audits_after.len(), audits_before.len() + 1, "重载的条目 + 本次 AuditList 自己的一条");
    assert_eq!(&audits_after[..audits_before.len()], &audits_before[..], "审计列表必须从磁盘重载");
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

/// `/metrics` 自己就能触发停机（认证失败的审计写不进去）：写完 503 后进程必须退出，
/// 不能停在“已停机”状态继续活着。
#[test]
fn metrics_halt_answers_503_then_the_process_exits() {
    let dir = tmp("metrics-halt");
    // HTTP 门户要求令牌表非空（空表时拒绝启动）：先写一个 0600 的令牌表。
    let mut store = TokenStore::empty();
    store.insert("h1-metrics-token", "h1-test".into(), ActorRole::Admin).unwrap();
    store.save(&dir.join("tokens.toml")).unwrap();

    let port = free_port();
    let mut child = spawn_factoryd_with(&dir, Some(&format!("127.0.0.1:{port}")));
    wait_ready(&dir);
    // 让审计日志写不进去：把 audit.jsonl 换成同名目录。
    let audit = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&audit);
    std::fs::create_dir(&audit).unwrap();

    // 令牌无效：认证失败的审计写失败 → 停机 → 503。
    let mut s = connect_http(port);
    s.write_all(
        b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong-token\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    assert!(resp.contains("503"), "审计写失败导致停机时 /metrics 必须回 503: {resp}");

    let status = wait_exit(&mut child, 10);
    let stderr = stderr_of(&mut child);
    assert_eq!(status.code(), Some(1), "必须以退出码 1 结束: {status:?}\n{stderr}");
}
