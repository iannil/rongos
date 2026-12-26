//! 14.2 调度域 daemon 集成测试：节点注册 / 心跳失联 / 撤销 / 租约先行 /
//! 领取与结果回传 / 预算 / 拒绝维度 / 重启恢复 / 角色门禁。
//! UDS 真实连接；临时目录按 pid + 纳秒唯一；心跳超时与租约 TTL 走构造字段。

use factory_core::governance::ActorRole;
use factory_core::runtime::RuntimeClient;
use factory_core::scheduler::{LeaseState, NodeState, TaskRecord, TaskState, TeamProfile};
use factory_core::space::{Space, SpaceKind};
use factory_core::wal::FactoryStateSnapshot;
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{
    ClaimedTask, FactoryRequest as Request, FactoryResponse as Response, FactoryService,
    TaskResultStatus,
};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 调度测试不真的拉起 Agent。
#[derive(Default)]
struct FakeRuntime(AtomicU64);
impl RuntimeClient for FakeRuntime {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        assert_eq!(spec.labels.get(abi::REQUIRE_METERED_REGISTRATION).map(String::as_str), Some("1"));
        Ok(self.0.fetch_add(1, Ordering::Relaxed) as u32 + 1)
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

type Svc = FactoryService<FakeRuntime>;

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    // 直接放 /tmp：UDS 路径有 SUN_LEN（104）上限，不能使用过长的临时目录名。
    let dir = PathBuf::from("/tmp").join(format!("rs-{tag}-{}-{seq}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build(dir: &Path, heartbeat_timeout_ms: u64, lease_ttl_ms: u64) -> Svc {
    let svc = FactoryService::new(
        FakeRuntime::default(),
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    let svc = svc
        .with_memory_root(&dir.join("memory"))
        .expect("测试记忆目录可打开");
    svc.with_scheduler_timeouts(heartbeat_timeout_ms, lease_ttl_ms)
}

/// 起一个固定对端身份的 UDS 服务（内核身份由测试给出）。
fn serve(sock: &Path, svc: Arc<Mutex<Svc>>, caller: UdsCaller) {
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = svc.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<Request>(&mut s) else { return };
                let resp = match svc.lock() {
                    Ok(mut g) => g.handle_uds(caller, req),
                    Err(_) => return,
                };
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
}

fn call(sock: &Path, req: Request) -> Response {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<Response>(&mut s).unwrap()
}

struct Rig {
    gateway: gateway::usage::LocalGateway,
    dir: PathBuf,
    root: PathBuf,
    arch: PathBuf,
    dev: PathBuf,
    ops: PathBuf,
    svc: Arc<Mutex<Svc>>,
}

impl Rig {
    fn new(tag: &str, heartbeat_timeout_ms: u64, lease_ttl_ms: u64) -> Rig {
        let dir = tmp_dir(tag);
        let mut svc = build(&dir, heartbeat_timeout_ms, lease_ttl_ms);
        let gateway = gateway::usage::LocalGateway::start(&dir, ["dept".into(),"sp".into()].into()).unwrap();
        svc.use_local_gateway(&gateway);
        svc.actors = ActorDirectory::from_entries(vec![
            (1001, "arch".into(), ActorRole::Architect),
            (1002, "dev".into(), ActorRole::Developer),
            (1003, "ops".into(), ActorRole::OpsEngineer),
        ])
        .expect("测试身份表可加载");
        let svc = Arc::new(Mutex::new(svc));
        let root = dir.join("r.sock");
        let arch = dir.join("a.sock");
        let dev = dir.join("d.sock");
        let ops = dir.join("o.sock");
        serve(&root, svc.clone(), UdsCaller::root(None));
        serve(&arch, svc.clone(), UdsCaller { uid: 1001, gid: 1001, pid: None });
        serve(&dev, svc.clone(), UdsCaller { uid: 1002, gid: 1002, pid: None });
        serve(&ops, svc.clone(), UdsCaller { uid: 1003, gid: 1003, pid: None });
        Rig { dir, root, arch, dev, ops, svc, gateway }
    }

    fn snapshot(&self) -> FactoryStateSnapshot {
        self.svc.lock().unwrap().snapshot()
    }

    /// 重启用同一状态目录重建服务（h1 风格），返回新服务与新的 root 套接字。
    fn rebuild(&self, heartbeat_timeout_ms: u64, lease_ttl_ms: u64) -> (Arc<Mutex<Svc>>, PathBuf) {
        let mut svc = build(&self.dir, heartbeat_timeout_ms, lease_ttl_ms);
        svc.use_local_gateway(&self.gateway);
        let svc = Arc::new(Mutex::new(svc));
        let sock = self.dir.join(format!("r{}.sock", SEQ.fetch_add(1, Ordering::Relaxed)));
        serve(&sock, svc.clone(), UdsCaller::root(None));
        (svc, sock)
    }
}

fn space(id: &str, kind: SpaceKind, parent: Option<&str>, tokens: u64) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: parent.map(String::from),
        kind,
        quota: abi::Quota { tokens, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn seed_spaces(sock: &Path) {
    assert!(
        matches!(
            call(sock, Request::SpaceCreate(space("dept", SpaceKind::Department, None, 1_000_000))),
            Response::Ok
        ),
        "部门空间创建失败"
    );
    assert!(
        matches!(
            call(sock, Request::SpaceCreate(space("sp", SpaceKind::Project, Some("dept"), 500))),
            Response::Ok
        ),
        "项目空间创建失败"
    );
}

fn seed_space_budget(rig: &Rig) {
    seed_spaces(&rig.root);
    assert!(
        matches!(
            call(
                &rig.root,
                Request::SpaceSetBudget { space_id: "dept".into(), token_budget: 1_000_000 }
            ),
            Response::Ok
        ),
        "预算池设置失败"
    );
}

fn team_profile(team: &str) -> TeamProfile {
    TeamProfile {
        team: team.into(),
        spaces: vec!["sp".into()],
        lines: vec!["main".into()],
        department: "dept".into(),
    }
}

fn set_team(sock: &Path, team: &str) {
    let resp = call(sock, Request::TeamProfileSet { profile: team_profile(team) });
    assert!(matches!(resp, Response::Ok), "团队资质设置失败: {resp:?}");
}

fn register_on(sock: &Path, id: &str, capacity: u32, teams: &[&str], sandbox: bool) -> String {
    let resp = call(
        sock,
        Request::NodeRegister {
            node_id: id.into(),
            capacity,
            teams: teams.iter().map(|t| t.to_string()).collect(),
            sandbox_active: sandbox,
        },
    );
    match resp {
        Response::NodeRegistered(reg) => {
            assert_eq!(reg.node_id, id);
            assert!(!reg.token.is_empty(), "注册响应必须一次性返回明文 token");
            reg.token
        }
        other => panic!("节点注册失败: {other:?}"),
    }
}

fn register(rig: &Rig, id: &str, capacity: u32, teams: &[&str], sandbox: bool) -> String {
    register_on(&rig.root, id, capacity, teams, sandbox)
}

fn task(id: &str, team: &str, priority: u32, sandbox_required: bool) -> TaskRecord {
    TaskRecord {
        task_id: id.into(),
        space_id: "sp".into(),
        line: "main".into(),
        title: format!("任务 {id}"),
        priority,
        team: team.into(),
        sandbox_required,
        workspace: String::new(),
        state: TaskState::Queued,
    }
}

fn task_in(
    id: &str,
    team: &str,
    priority: u32,
    sandbox_required: bool,
    workspace: &Path,
) -> TaskRecord {
    let mut t = task(id, team, priority, sandbox_required);
    t.workspace = workspace.to_string_lossy().into_owned();
    t
}

fn submit(sock: &Path, task: TaskRecord) -> Response {
    call(sock, Request::TaskSubmit { task })
}

fn claim(sock: &Path, node: &str, token: &str) -> Response {
    call(sock, Request::TaskClaim { node_id: node.into(), token: token.into() })
}

fn claimed(resp: Response) -> ClaimedTask {
    match resp {
        Response::TaskClaim(Some(c)) => c,
        other => panic!("预期领取成功，得到 {other:?}"),
    }
}

fn err(resp: Response) -> (u16, String) {
    match resp {
        Response::Err { code, message } => (code, message),
        other => panic!("预期 Err，得到 {other:?}"),
    }
}

fn result_req(node: &str, token: &str, task_id: &str, attempt: u64) -> Request {
    Request::TaskResultSubmit {
        node_id: node.into(),
        token: token.into(),
        task_id: task_id.into(),
        attempt,
        digest: "sha256:result".into(),
        summary: "完成".into(),
        artifact_rel_path: None,
    }
}

#[test]
fn claim_routes_by_priority_and_capacity() {
    let rig = Rig::new("route", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    let n2 = register(&rig, "n2", 2, &["team-a"], true);

    // token 明文只在注册响应出现一次：快照/WAL 只存 sha256，WAL 不含明文
    let snap0 = rig.snapshot();
    let digest = factory_toolbus::sha256::sha256_hex(n1.as_bytes());
    assert_eq!(snap0.nodes["n1"].token_sha256, digest, "daemon 只存 token 的 sha256");
    let wal_text = std::fs::read_to_string(rig.dir.join("factory.state.wal.jsonl")).unwrap_or_default();
    assert!(wal_text.contains(&digest), "WAL 应记录 token 摘要");
    assert!(!wal_text.contains(&n1), "WAL 不得出现明文 token");

    assert!(matches!(submit(&rig.root, task("t-low", "team-a", 1, true)), Response::Ok));
    assert!(matches!(submit(&rig.root, task("t-high", "team-a", 2, true)), Response::Ok));

    let first = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(first.task.task_id, "t-high", "必须先派 priority 更高的任务");
    assert_eq!(first.attempt, 1);
    assert_eq!(first.node_id, "n1");
    assert!(first.expires_at_ms > 0);
    let joined = first.reasons.join("|");
    for dim in ["团队", "空间", "产线", "沙箱", "容量"] {
        assert!(joined.contains(dim), "选择理由必须说明维度 {dim}: {joined}");
    }

    // 同节点容量 2：第二条仍可由 n1 领取（pick_node 以领取节点为候选集）
    let second = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(second.task.task_id, "t-low");
    assert_eq!(second.attempt, 1);

    let (_, msg) = err(claim(&rig.root, "n2", &n2));
    assert!(msg.contains("Queued"), "无任务应说明 Queued: {msg}");
    assert!(msg.contains("没有"), "{msg}");
}

#[test]
fn result_submit_accepts_current_lease_and_rejects_stale_or_foreign() {
    let rig = Rig::new("result", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    let n2 = register(&rig, "n2", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    assert!(matches!(submit(&rig.root, task("t2", "team-a", 5, true)), Response::Ok));

    let c1 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c1.task.task_id, "t1");
    let c2 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c2.task.task_id, "t2");

    // node2 提交 node1 的任务 → stale（节点不符）
    let (_, msg) = err(call(
        &rig.root,
        Request::TaskResultSubmit {
            node_id: "n2".into(),
            token: n2.clone(),
            task_id: "t2".into(),
            attempt: c2.attempt,
            digest: "sha256:steal".into(),
            summary: "冒领".into(),
            artifact_rel_path: None,
        },
    ));
    assert!(msg.contains("stale"), "跨节点提交必须拒绝为 stale: {msg}");

    // 错误 token → 身份不符，且不得回显 token 原文
    let bogus = "bogus-token-do-not-echo";
    let (code, msg) = err(call(
        &rig.root,
        Request::TaskResultSubmit {
            node_id: "n1".into(),
            token: bogus.into(),
            task_id: "t1".into(),
            attempt: c1.attempt,
            digest: "sha256:ok".into(),
            summary: "ok".into(),
            artifact_rel_path: None,
        },
    ));
    assert_eq!(code, abi::EPERM);
    assert!(msg.contains("身份不符"), "{msg}");
    assert!(!msg.contains(bogus), "错误文案不得回显 token: {msg}");

    // 正确凭据 + 当前 attempt → accepted
    let resp = call(
        &rig.root,
        Request::TaskResultSubmit {
            node_id: "n1".into(),
            token: n1.clone(),
            task_id: "t1".into(),
            attempt: c1.attempt,
            digest: "sha256:res1".into(),
            summary: "完成".into(),
            artifact_rel_path: None,
        },
    );
    match resp {
        Response::TaskResult { status, result } => {
            assert_eq!(status, TaskResultStatus::Accepted);
            assert_eq!(result.task_id, "t1");
            assert_eq!(result.node_id, "n1");
            assert_eq!(result.attempt, 1);
            assert_eq!(result.digest, "sha256:res1");
            assert_eq!(result.summary, "完成");
        }
        other => panic!("预期 TaskResult Accepted，得到 {other:?}"),
    }

    // 已提交后旧尝试号重发 → stale，不得覆盖
    let (_, msg) = err(call(
        &rig.root,
        Request::TaskResultSubmit {
            node_id: "n1".into(),
            token: n1.clone(),
            task_id: "t1".into(),
            attempt: c1.attempt,
            digest: "sha256:tampered".into(),
            summary: "篡改".into(),
            artifact_rel_path: None,
        },
    ));
    assert!(msg.contains("stale"), "重复/旧结果必须拒绝为 stale: {msg}");

    let snap = rig.snapshot();
    assert_eq!(snap.tasks["t1"].state, TaskState::Completed);
    assert_eq!(snap.tasks["t2"].state, TaskState::Dispatched);
    assert_eq!(snap.task_results["t1"].digest, "sha256:res1");
    assert_eq!(snap.task_results["t1"].summary, "完成");
}

#[test]
fn heartbeat_lost_suspends_and_heartbeat_recovers() {
    let rig = Rig::new("heartbeat", 1_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));

    std::thread::sleep(Duration::from_millis(1_300));
    let (_, msg) = err(claim(&rig.root, "n1", &n1));
    assert!(msg.contains("Suspended"), "失联节点领取必须拒绝并点名 Suspended: {msg}");
    assert_eq!(rig.snapshot().nodes["n1"].state, NodeState::Suspended, "懒检查必须落 WAL Suspended");

    let hb = call(&rig.root, Request::NodeHeartbeat { node_id: "n1".into(), token: n1.clone() });
    assert!(matches!(hb, Response::Ok), "心跳失败: {hb:?}");
    assert_eq!(rig.snapshot().nodes["n1"].state, NodeState::Active, "心跳成功恢复 Active");

    let c = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c.task.task_id, "t1");
    assert_eq!(c.attempt, 1);
}

#[test]
fn lease_expiry_requeues_with_next_attempt_and_rejects_old() {
    let rig = Rig::new("expiry", 60_000, 1_500);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));

    let c1 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c1.attempt, 1);

    std::thread::sleep(Duration::from_millis(1_800));
    // 到期后 claim 路径先触发 LeaseExpired，再以 attempt=2 重分配同一任务
    let c2 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c2.task.task_id, "t1");
    assert_eq!(c2.attempt, 2, "重分配必须递增尝试号");

    let snap = rig.snapshot();
    let l1 = snap.leases.iter().find(|l| l.task_id == "t1" && l.attempt == 1).unwrap();
    let l2 = snap.leases.iter().find(|l| l.task_id == "t1" && l.attempt == 2).unwrap();
    assert_eq!(l1.state, LeaseState::Expired);
    assert_eq!(l2.state, LeaseState::Held);

    // 旧 attempt=1 回传 → stale
    let (_, msg) = err(call(&rig.root, result_req("n1", &n1, "t1", 1)));
    assert!(msg.contains("stale"), "旧尝试号结果必须拒绝为 stale: {msg}");

    // 当前 attempt=2 回传 → accepted
    match call(&rig.root, result_req("n1", &n1, "t1", 2)) {
        Response::TaskResult { status, result } => {
            assert_eq!(status, TaskResultStatus::Accepted);
            assert_eq!(result.attempt, 2);
        }
        other => panic!("预期 attempt=2 accepted，得到 {other:?}"),
    }
}

#[test]
fn revoke_expires_held_leases_and_blocks_claim_and_heartbeat() {
    let rig = Rig::new("revoke", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    let n2 = register(&rig, "n2", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    let c1 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c1.attempt, 1);

    let revoke = call(&rig.root, Request::NodeRevoke { node_id: "n1".into() });
    assert!(matches!(revoke, Response::Ok), "撤销失败: {revoke:?}");
    let snap = rig.snapshot();
    assert_eq!(snap.nodes["n1"].state, NodeState::Revoked);
    assert_eq!(snap.leases[0].state, LeaseState::Expired, "在途租约必须终结为 Expired");
    assert_eq!(snap.tasks["t1"].state, TaskState::Queued, "任务回到 Queued 待重分配");

    let (code, msg) = err(call(
        &rig.root,
        Request::NodeHeartbeat { node_id: "n1".into(), token: n1.clone() },
    ));
    assert_eq!(code, abi::EPERM);
    assert!(msg.contains("Revoked"), "撤销节点心跳必须拒绝: {msg}");

    let (code, msg) = err(claim(&rig.root, "n1", &n1));
    assert_eq!(code, abi::EPERM);
    assert!(msg.contains("Revoked"), "撤销节点领取必须拒绝: {msg}");

    // 另一节点可重分配，尝试号递增到 2
    let c2 = claimed(claim(&rig.root, "n2", &n2));
    assert_eq!(c2.task.task_id, "t1");
    assert_eq!(c2.attempt, 2);
}

#[test]
fn f02_fix2_factory_usage_paths_survive_service_masks_without_general_gateway_access() {
    use rongos_app::{manifest::AppManifest, paths::AppPaths, service::ServiceUnit};
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let app = AppManifest::from_plist(&repo.join("apps/factory/Contents/Info.plist")).unwrap();
    let paths = AppPaths::for_id(Path::new("/"), &app.id).unwrap();
    let unit = ServiceUnit::render(&app, &app.services[0], &paths).unwrap();
    assert!(unit.contains("User=rongos-factory\n"));
    assert!(unit.contains("ProtectSystem=strict\n"));
    assert!(!unit.contains("/run/rongos/gateway.sock"));
    assert!(!unit.contains("/run/rongos/agentd.sock"));
    let writer = std::fs::read_to_string(repo.join("deploy/systemd/rongos-gateway.service")).unwrap();
    assert!(writer.contains("ProtectSystem=strict\n"));
    assert!(writer.contains("StateDirectoryMode=0700\n"));
    assert!(writer.lines().filter_map(|l| l.strip_prefix("ReadWritePaths="))
        .flat_map(str::split_whitespace).any(|p| p == "-/run/rongos-factory-usage"));
    let installer = std::fs::read_to_string(repo.join("deploy/install-host.sh")).unwrap();
    assert!(installer.contains("install -dm700 /var/lib/rongos/gateway\n"));
    for path in ["/etc/rongos-factory-usage/client.json", "/run/rongos-factory-usage/usage.sock"] {
        assert!(!unit.lines().filter_map(|l| l.strip_prefix("TemporaryFileSystem="))
            .any(|root| Path::new(path).starts_with(root.split(':').next().unwrap())));
        assert!(std::fs::read_to_string(repo.join("deploy/README.md")).unwrap().contains(path));
    }
    assert!(std::fs::read_to_string(repo.join("deploy/migrate-factory.py")).unwrap()
        .contains("'RONGOS_FACTORY_USAGE_CONFIG': '/etc/rongos-factory-usage/client.json'"));
}

#[test]
fn usage_cli_shares_the_live_projection_and_retains_unconfirmed_occupancy() {
    let rig = Rig::new("budget-cli", 60_000, 60_000);
    seed_space_budget(&rig);
    rig.gateway.register(8, "sp", 40).unwrap();
    rig.gateway.debit(8, 40).unwrap();
    rig.gateway.unregister(8).unwrap();
    let cli = |args: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_factoryctl"))
            .env("RONGOS_FACTORY_SOCK", &rig.root).arg("--jsonl").args(args).output().unwrap();
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let b = cli(&["budget", "sp"]);
    let e = cli(&["efficiency"]);
    let p = cli(&["price", "simple", "main"]);
    assert_eq!(b["Budget"]["used"],40);
    assert_eq!(b["Budget"]["usage"]["status"],"fresh");
    assert_eq!(e["Efficiency"]["tokens_by_space"]["sp"],40);
    assert_eq!(b["Budget"]["usage"]["seq"],e["Efficiency"]["usage"]["seq"]);
    assert_eq!(b["Budget"]["usage"]["seq"],p["Pricing"]["usage"]["seq"]);
    let ws = rig.dir.join("workspaces/f02");
    std::fs::create_dir_all(&ws).unwrap();
    let args = ["dispatch-once", "r1", "sp", "ai_req", ws.to_str().unwrap(), "task", "20"];
    assert_eq!(cli(&args)["Dispatched"]["effective_quota"]["tokens"], 20);
    // 仅有 runtime.spawn 的响应，没有网关实例或终态，不得重派、不得读出虚假余额。
    assert_eq!(cli(&args)["Err"]["code"],abi::EAGAIN);
    assert_eq!(cli(&["budget", "sp"])["Err"]["code"],abi::EAGAIN);
}

#[test]
fn claim_preserves_eagain_on_usage_disconnect() {
    let rig = Rig::new("budget-down", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    std::fs::remove_file(rig.gateway.client().socket).unwrap();
    assert_eq!(err(claim(&rig.root,"n1",&n1)).0,abi::EAGAIN);
    assert_eq!(rig.snapshot().tasks["t1"].state,TaskState::Queued);
}

#[test]
fn claim_requires_budget_pool_and_rejects_over_limit() {
    // 无池：拒绝，任务保持 Queued
    let rig = Rig::new("budget-none", 60_000, 60_000);
    seed_spaces(&rig.root);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    let (_, msg) = err(claim(&rig.root, "n1", &n1));
    assert!(msg.to_lowercase().contains("budget"), "无池拒绝文案必须含 budget: {msg}");
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Queued);

    // 池存在但超限：拒绝，任务保持 Queued
    let rig = Rig::new("budget-limit", 60_000, 60_000);
    seed_space_budget(&rig);
    assert!(matches!(
        call(&rig.root, Request::SpaceSetBudget { space_id: "dept".into(), token_budget: 1 }),
        Response::Ok
    ));
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    let (_, msg) = err(claim(&rig.root, "n1", &n1));
    assert!(msg.to_lowercase().contains("budget"), "超限拒绝文案必须含 budget: {msg}");
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Queued);
}

#[test]
fn claim_refusals_name_missing_dimension() {
    let rig = Rig::new("refuse", 60_000, 60_000);
    seed_space_budget(&rig);
    // 团队资质尚未配置；node 沙箱未自检
    let n1 = register(&rig, "n1", 2, &["team-a"], false);
    assert!(matches!(submit(&rig.root, task("t-no-team", "ghost", 5, true)), Response::Ok));
    let (_, msg) = err(claim(&rig.root, "n1", &n1));
    assert!(msg.contains("团队") && msg.contains("ghost"), "团队缺失必须点名团队维度: {msg}");

    // 配置 team-a 后仍有 sandbox_required 任务：沙箱维度点名
    set_team(&rig.root, "team-a");
    assert!(matches!(submit(&rig.root, task("t-sandbox", "team-a", 5, true)), Response::Ok));
    let (_, msg) = err(claim(&rig.root, "n1", &n1));
    assert!(msg.contains("沙箱"), "沙箱不足必须点名沙箱维度: {msg}");
}

#[test]
fn restart_restores_scheduler_sets_and_suspends_until_heartbeat() {
    let rig = Rig::new("restart", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    let n2 = register(&rig, "n2", 2, &["team-a"], true);
    assert!(matches!(submit(&rig.root, task("t1", "team-a", 5, true)), Response::Ok));
    assert!(matches!(submit(&rig.root, task("t2", "team-a", 5, true)), Response::Ok));
    let c1 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c1.task.task_id, "t1");
    match call(&rig.root, result_req("n1", &n1, "t1", c1.attempt)) {
        Response::TaskResult { status, .. } => assert_eq!(status, TaskResultStatus::Accepted),
        other => panic!("t1 回传失败: {other:?}"),
    }
    let c2 = claimed(claim(&rig.root, "n2", &n2));
    assert_eq!(c2.task.task_id, "t2");

    // snapshot() 必须包含真实调度集合（还 Task 3 占位债）
    let snap = rig.snapshot();
    assert_eq!(snap.nodes.len(), 2);
    assert_eq!(snap.teams.len(), 1);
    assert_eq!(snap.tasks.len(), 2);
    assert_eq!(snap.leases.len(), 2);
    assert_eq!(snap.task_results.len(), 1);
    assert_eq!(snap.tasks["t1"].state, TaskState::Completed);
    assert_eq!(snap.tasks["t2"].state, TaskState::Dispatched);
    assert_eq!(snap.task_results["t1"].node_id, "n1");

    // 重启：集合完整恢复，节点按快照仍是 Active，心跳内存表归零
    let (restarted, sock) = rig.rebuild(1_000, 60_000);
    {
        let svc = restarted.lock().unwrap();
        let s = svc.snapshot();
        assert_eq!(s.nodes.len(), 2);
        assert_eq!(s.teams.len(), 1);
        assert_eq!(s.tasks.len(), 2);
        assert_eq!(s.leases.len(), 2);
        assert_eq!(s.task_results.len(), 1);
        assert_eq!(s.nodes["n1"].state, NodeState::Active);
        assert_eq!(s.task_results["t1"].digest, "sha256:result");
        assert_eq!(
            s.leases.iter().filter(|l| l.task_id == "t2" && l.state == LeaseState::Held).count(),
            1,
            "重启后 Held 租约必须完整恢复"
        );
    }

    // 首请求即 lazy 失联检查：last_seen=0 → 全部 Active 节点置 Suspended
    match call(&sock, Request::NodeList) {
        Response::Nodes(nodes) => {
            assert_eq!(nodes.len(), 2);
            assert!(nodes.iter().all(|n| n.state == NodeState::Suspended), "{nodes:?}");
        }
        other => panic!("NodeList 失败: {other:?}"),
    }
    assert_eq!(restarted.lock().unwrap().snapshot().nodes["n2"].state, NodeState::Suspended);

    // 心跳恢复 n1；n2 保持 Suspended；n1 可领取新任务
    assert!(matches!(
        call(&sock, Request::NodeHeartbeat { node_id: "n1".into(), token: n1.clone() }),
        Response::Ok
    ));
    assert!(matches!(call(&sock, Request::TaskSubmit { task: task("t3", "team-a", 5, true) }), Response::Ok));
    let c3 = claimed(claim(&sock, "n1", &n1));
    assert_eq!(c3.task.task_id, "t3");
    assert_eq!(c3.attempt, 1);

    let s2 = restarted.lock().unwrap().snapshot();
    assert_eq!(s2.nodes["n1"].state, NodeState::Active);
    assert_eq!(s2.nodes["n2"].state, NodeState::Suspended);
    assert_eq!(
        s2.leases.iter().filter(|l| l.task_id == "t2" && l.state == LeaseState::Held).count(),
        1,
        "未到期租约不被懒检查触碰"
    );
}

#[test]
fn role_gate_limits_scheduler_control_requests() {
    let rig = Rig::new("role", 60_000, 60_000);
    seed_space_budget(&rig);

    // 节点注册 / 团队资质仅 Admin：Architect 亦拒
    let (code, _) = err(call(
        &rig.arch,
        Request::NodeRegister {
            node_id: "n-arch".into(),
            capacity: 1,
            teams: vec!["team-a".into()],
            sandbox_active: true,
        },
    ));
    assert_eq!(code, abi::EPERM);
    let (code, _) = err(call(
        &rig.arch,
        Request::TeamProfileSet { profile: team_profile("team-a") },
    ));
    assert_eq!(code, abi::EPERM);

    set_team(&rig.root, "team-a");
    register(&rig, "n1", 2, &["team-a"], true);

    // 任务提交：Admin 与 Architect Ok；Developer / OpsEngineer 拒
    assert!(matches!(call(&rig.arch, Request::TaskSubmit { task: task("ta", "team-a", 1, true) }), Response::Ok));
    assert!(matches!(submit(&rig.root, task("tr", "team-a", 1, true)), Response::Ok));
    assert_eq!(err(call(&rig.dev, Request::TaskSubmit { task: task("td", "team-a", 1, true) })).0, abi::EPERM);
    assert_eq!(err(call(&rig.ops, Request::TaskSubmit { task: task("to", "team-a", 1, true) })).0, abi::EPERM);

    // 任务取消：Admin/Architect Ok；其它角色拒
    assert!(matches!(
        call(&rig.arch, Request::TaskCancel { task_id: "ta".into(), reason: "取消".into() }),
        Response::Ok
    ));
    assert_eq!(rig.snapshot().tasks["ta"].state, TaskState::Cancelled);
    assert_eq!(
        err(call(&rig.dev, Request::TaskCancel { task_id: "tr".into(), reason: "x".into() })).0,
        abi::EPERM
    );
    assert_eq!(
        err(call(&rig.ops, Request::TaskCancel { task_id: "tr".into(), reason: "x".into() })).0,
        abi::EPERM
    );

    // 节点撤销仅 Admin；Admin 撤销 Ok
    assert_eq!(err(call(&rig.arch, Request::NodeRevoke { node_id: "n1".into() })).0, abi::EPERM);
    assert_eq!(err(call(&rig.dev, Request::NodeRevoke { node_id: "n1".into() })).0, abi::EPERM);
    assert!(matches!(call(&rig.root, Request::NodeRevoke { node_id: "n1".into() }), Response::Ok));

    // 已认证查询：NodeList / TaskList 各角色可读（可见域按既有 list_scope）
    assert!(matches!(call(&rig.dev, Request::NodeList), Response::Nodes(_)));
    assert!(matches!(call(&rig.dev, Request::TaskList), Response::Tasks(_)));
    match call(&rig.root, Request::TaskList) {
        Response::Tasks(tasks) => assert_eq!(tasks.len(), 2),
        other => panic!("TaskList 失败: {other:?}"),
    }
}

fn result_req_artifact(
    node: &str,
    token: &str,
    task_id: &str,
    attempt: u64,
    digest: &str,
    artifact: Option<&str>,
) -> Request {
    Request::TaskResultSubmit {
        node_id: node.into(),
        token: token.into(),
        task_id: task_id.into(),
        attempt,
        digest: digest.into(),
        summary: "完成".into(),
        artifact_rel_path: artifact.map(str::to_string),
    }
}

// —— 14.3 工作区快照摘要、回传核摘要与个人记忆 ——

#[test]
fn submit_with_symlink_workspace_is_rejected_and_task_not_queued() {
    let rig = Rig::new("snap-neg", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    register(&rig, "n1", 2, &["team-a"], true);

    let ws_root = rig.dir.join("workspaces");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = ws_root.join("ws-bad");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("approved.txt"), "approved input").unwrap();
    let outside = rig.dir.join("outside.txt");
    std::fs::write(&outside, "not approved").unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("escape.txt")).unwrap();

    let (code, msg) = err(submit(&rig.root, task_in("t-bad", "team-a", 5, true, &ws)));
    assert_eq!(code, abi::EINVAL);
    assert!(
        msg.contains("符号链接") || msg.to_lowercase().contains("symlink"),
        "符号链接工作区必须拒绝: {msg}"
    );
    let snap = rig.snapshot();
    assert!(!snap.tasks.contains_key("t-bad"), "快照失败时任务不得入队: {:?}", snap.tasks.keys());
    let wal_text =
        std::fs::read_to_string(rig.dir.join("factory.state.wal.jsonl")).unwrap_or_default();
    assert!(!wal_text.contains("t-bad"), "失败的任务提交不得落 WAL: {wal_text}");

    // 修复工作区（去掉符号链接）后同一任务可提交
    std::fs::remove_file(ws.join("escape.txt")).unwrap();
    assert!(matches!(
        submit(&rig.root, task_in("t-good", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    assert!(rig.snapshot().tasks.contains_key("t-good"));
}

#[test]
fn claim_returns_stable_snapshot_and_regenerates_after_restart() {
    let rig = Rig::new("snap-claim", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let token = register(&rig, "n1", 2, &["team-a"], true);

    let ws_root = rig.dir.join("workspaces");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = ws_root.join("ws-1");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(ws.join("src/main.rs"), "fn main() {}").unwrap();
    std::fs::write(ws.join("README.md"), "approved input").unwrap();
    let expected = factory_core::snapshot::create_workspace_snapshot(
        &ws,
        factoryd::SNAPSHOT_MAX_TOTAL_BYTES,
    )
    .unwrap();

    assert!(matches!(
        submit(&rig.root, task_in("t1", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    // 输入快照是校验材料，不进 WAL
    let wal_text =
        std::fs::read_to_string(rig.dir.join("factory.state.wal.jsonl")).unwrap_or_default();
    assert!(
        !wal_text.contains(&expected.root_digest),
        "快照摘要不得进 WAL（内存态按需重生成）"
    );

    let c1 = claimed(claim(&rig.root, "n1", &token));
    assert_eq!(c1.task.task_id, "t1");
    let snap1 = c1.snapshot.expect("领取响应必须附任务快照");
    assert_eq!(snap1, expected, "快照条目与 root_digest 必须确定性");
    assert_eq!(snap1.root_digest, expected.root_digest);

    // 重启前提交第二条同工作区任务（未领取）
    assert!(matches!(
        submit(&rig.root, task_in("t2", "team-a", 4, true, &ws)),
        Response::Ok
    ));

    // 重启（h1 风格）：内存快照表归零，节点待心跳
    let (restarted, sock) = rig.rebuild(60_000, 60_000);
    assert!(
        restarted.lock().unwrap().task_snapshots.is_empty(),
        "快照为内存态，重启后应丢失"
    );
    assert!(matches!(
        call(&sock, Request::NodeHeartbeat { node_id: "n1".into(), token: token.clone() }),
        Response::Ok
    ));
    let c2 = claimed(claim(&sock, "n1", &token));
    assert_eq!(c2.task.task_id, "t2");
    let snap2 = c2.snapshot.expect("重启后领取应按需重生成任务快照");
    assert_eq!(snap2.root_digest, expected.root_digest, "重生成后 root_digest 必须稳定");
    assert_eq!(snap2.entries, expected.entries);
    assert_eq!(snap2.total_bytes, expected.total_bytes);
    assert!(
        restarted.lock().unwrap().task_snapshots.contains_key("t2"),
        "按需重生成的快照应回填内存表"
    );
}

#[test]
fn artifact_digest_and_containment_checks_gate_result_submission() {
    let rig = Rig::new("artifact", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let token = register(&rig, "n1", 2, &["team-a"], true);

    let ws_root = rig.dir.join("workspaces");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = ws_root.join("ws-art");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    let body = b"artifact bytes v1";
    std::fs::write(ws.join("out/report.txt"), body).unwrap();
    let digest = factory_toolbus::sha256::sha256_hex(body);

    assert!(matches!(
        submit(&rig.root, task_in("t1", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    let c1 = claimed(claim(&rig.root, "n1", &token));

    // 正确制品路径 + 摘要（裸 hex）→ accepted
    match call(
        &rig.root,
        result_req_artifact("n1", &token, "t1", c1.attempt, &digest, Some("out/report.txt")),
    ) {
        Response::TaskResult { status, result } => {
            assert_eq!(status, TaskResultStatus::Accepted);
            assert_eq!(result.digest, digest);
        }
        other => panic!("摘要正确应接受，得到 {other:?}"),
    }
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Completed);

    // 第二条任务：验证失败不结算，任务保持 Dispatched、租约仍 Held
    assert!(matches!(
        submit(&rig.root, task_in("t2", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    let c2 = claimed(claim(&rig.root, "n1", &token));
    assert_eq!(c2.task.task_id, "t2");

    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact(
            "n1",
            &token,
            "t2",
            c2.attempt,
            &factory_toolbus::sha256::sha256_hex(b"other content"),
            Some("out/report.txt"),
        ),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("digest-mismatch"), "摘要不符必须点名 digest-mismatch: {msg}");
    let snap = rig.snapshot();
    assert_eq!(snap.tasks["t2"].state, TaskState::Dispatched, "摘要不符不得结算任务");
    assert!(!snap.task_results.contains_key("t2"));
    assert!(
        snap.leases.iter().any(|l| l.task_id == "t2" && l.state == LeaseState::Held),
        "失败提交不得终结当前租约"
    );

    // 缺失文件 → artifact-missing
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact("n1", &token, "t2", c2.attempt, &digest, Some("out/missing.txt")),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("artifact-missing"), "缺失制品必须点名 artifact-missing: {msg}");
    assert_eq!(rig.snapshot().tasks["t2"].state, TaskState::Dispatched);

    // 越界路径（.. 与绝对路径）→ 文案含 path
    for bad in ["../outside.txt", "/etc/passwd", "out/../../outside.txt"] {
        let (code, msg) = err(call(
            &rig.root,
            result_req_artifact("n1", &token, "t2", c2.attempt, &digest, Some(bad)),
        ));
        assert_eq!(code, abi::EINVAL, "越界路径必须拒绝: {bad}");
        assert!(msg.contains("path"), "越界文案必须含 path: {msg}");
    }

    // 工作区内指向外部的符号链接（提交后植入）→ canonicalize 越界拒绝
    let outside = rig.dir.join("outside-artifact.txt");
    std::fs::write(&outside, body).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("escape.txt")).unwrap();
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact("n1", &token, "t2", c2.attempt, &digest, Some("escape.txt")),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("path"), "符号链接越界文案必须含 path: {msg}");
    assert_eq!(rig.snapshot().tasks["t2"].state, TaskState::Dispatched);

    // 合法路径 + `sha256:` 前缀摘要 → accepted
    match call(
        &rig.root,
        result_req_artifact(
            "n1",
            &token,
            "t2",
            c2.attempt,
            &format!("sha256:{digest}"),
            Some("out/report.txt"),
        ),
    ) {
        Response::TaskResult { status, result } => {
            assert_eq!(status, TaskResultStatus::Accepted);
            assert_eq!(result.attempt, c2.attempt);
        }
        other => panic!("合法制品应接受，得到 {other:?}"),
    }
    assert_eq!(rig.snapshot().tasks["t2"].state, TaskState::Completed);
}

#[test]
fn artifact_probe_requires_lease_ownership_and_hides_actual_digest() {
    let rig = Rig::new("probe", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let n1 = register(&rig, "n1", 2, &["team-a"], true);
    let n2 = register(&rig, "n2", 2, &["team-a"], true);

    let ws_root = rig.dir.join("workspaces");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = ws_root.join("ws-probe");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    let secret = b"secret artifact for probe";
    std::fs::write(ws.join("out/secret.txt"), secret).unwrap();
    let actual = factory_toolbus::sha256::sha256_hex(secret);
    let probe = factory_toolbus::sha256::sha256_hex(b"not the artifact");

    assert!(matches!(
        submit(&rig.root, task_in("t1", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    let c1 = claimed(claim(&rig.root, "n1", &n1));
    assert_eq!(c1.task.task_id, "t1");

    // 非承租节点（n2）带真实存在的制品路径 + 错误摘要探测 → 必须先判 stale，
    // 不得进入制品校验，也不得泄露存在性/实际摘要。
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact("n2", &n2, "t1", c1.attempt, &probe, Some("out/secret.txt")),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("stale"), "非承租节点探测必须 stale: {msg}");
    assert!(!msg.contains("digest-mismatch"), "授权失败不得做摘要校验: {msg}");
    assert!(!msg.contains("artifact-missing"), "授权失败不得探测制品存在性: {msg}");
    assert!(!msg.contains(&actual), "错误文案不得回显实际摘要: {msg}");
    assert!(ws.join("out/secret.txt").exists(), "探测不得产生文件访问副作用");
    assert_eq!(std::fs::read(ws.join("out/secret.txt")).unwrap(), secret);

    // 旧尝试号（0 < 当前租约 1）同样 stale，不触碰制品
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact(
            "n1",
            &n1,
            "t1",
            c1.attempt.saturating_sub(1),
            &probe,
            Some("out/secret.txt"),
        ),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("stale"), "旧尝试号探测必须 stale: {msg}");
    assert!(!msg.contains("digest-mismatch"), "旧尝试号不得做摘要校验: {msg}");
    assert!(!msg.contains("artifact-missing"), "旧尝试号不得探测制品存在性: {msg}");
    assert!(!msg.contains(&actual), "错误文案不得回显实际摘要: {msg}");

    // 无 Held 租约（任务未领取）同样 stale/no_lease，不触碰制品
    assert!(matches!(
        submit(&rig.root, task_in("t2", "team-a", 4, true, &ws)),
        Response::Ok
    ));
    let (_, msg) = err(call(
        &rig.root,
        result_req_artifact("n1", &n1, "t2", 1, &probe, Some("out/secret.txt")),
    ));
    assert!(msg.contains("stale") && msg.contains("no_lease"), "无租约必须 stale/no_lease: {msg}");
    assert!(!msg.contains("digest-mismatch") && !msg.contains("artifact-missing"), "{msg}");
    assert!(!msg.contains(&actual), "错误文案不得回显实际摘要: {msg}");

    let snap = rig.snapshot();
    assert_eq!(snap.tasks["t1"].state, TaskState::Dispatched, "探测不得结算任务");
    assert_eq!(snap.tasks["t2"].state, TaskState::Queued, "无租约探测不得改变任务状态");
    assert!(
        snap.leases.iter().any(|l| l.task_id == "t1" && l.state == LeaseState::Held),
        "探测不得终结当前租约"
    );
    assert!(!snap.task_results.contains_key("t1"));

    // 当前承租者通过授权后做摘要校验：digest-mismatch 不得回显实际摘要
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact("n1", &n1, "t1", c1.attempt, &probe, Some("out/secret.txt")),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("digest-mismatch"), "摘要不符必须点名 digest-mismatch: {msg}");
    assert!(!msg.contains(&actual), "digest-mismatch 文案不得回显实际摘要: {msg}");
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Dispatched);

    // 正确摘要仍可正常结算
    match call(
        &rig.root,
        result_req_artifact("n1", &n1, "t1", c1.attempt, &actual, Some("out/secret.txt")),
    ) {
        Response::TaskResult { status, .. } => assert_eq!(status, TaskResultStatus::Accepted),
        other => panic!("正确摘要应接受，得到 {other:?}"),
    }
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Completed);
}

#[test]
fn artifact_read_is_bounded_and_rejects_symlinked_files() {
    let rig = Rig::new("artifact-bounds", 60_000, 60_000);
    seed_space_budget(&rig);
    set_team(&rig.root, "team-a");
    let token = register(&rig, "n1", 2, &["team-a"], true);

    let ws_root = rig.dir.join("workspaces");
    std::fs::create_dir_all(&ws_root).unwrap();
    let ws = ws_root.join("ws-bounds");
    std::fs::create_dir_all(ws.join("out")).unwrap();
    let body = b"ok artifact";
    std::fs::write(ws.join("out/ok.txt"), body).unwrap();
    let digest = factory_toolbus::sha256::sha256_hex(body);

    assert!(matches!(
        submit(&rig.root, task_in("t1", "team-a", 5, true, &ws)),
        Response::Ok
    ));
    let c1 = claimed(claim(&rig.root, "n1", &token));
    assert_eq!(c1.attempt, 1);

    // 提交后植入（与真实场景一致）：超上限制品（稀疏文件，仅设置长度 > 64 MiB）与
    // 工作区内/外符号链接。提交期快照校验不覆盖提交后新出现的文件。
    let big = ws.join("big.bin");
    let big_file = std::fs::File::create(&big).unwrap();
    big_file.set_len(factoryd::SNAPSHOT_MAX_TOTAL_BYTES + 1).unwrap();
    drop(big_file);
    std::os::unix::fs::symlink(ws.join("out/ok.txt"), ws.join("link-in.txt")).unwrap();
    let outside = rig.dir.join("outside-bounds.txt");
    std::fs::write(&outside, body).unwrap();
    std::os::unix::fs::symlink(&outside, ws.join("link-out.txt")).unwrap();

    // 超上限 → Err 文案含上限值；不结算，任务保持 Dispatched、租约仍 Held
    let (code, msg) = err(call(
        &rig.root,
        result_req_artifact("n1", &token, "t1", c1.attempt, &digest, Some("big.bin")),
    ));
    assert_eq!(code, abi::EINVAL);
    assert!(msg.contains("上限"), "超限必须说明上限: {msg}");
    assert!(
        msg.contains(&factoryd::SNAPSHOT_MAX_TOTAL_BYTES.to_string()),
        "超限文案必须给出上限字节数: {msg}"
    );
    let snap = rig.snapshot();
    assert_eq!(snap.tasks["t1"].state, TaskState::Dispatched, "超限制品不得结算任务");
    assert!(
        snap.leases.iter().any(|l| l.task_id == "t1" && l.state == LeaseState::Held),
        "超限失败不得终结租约"
    );

    // 符号链接（无论指向工作区内还是外）→ Err 文案含 artifact 与 path
    for link in ["link-in.txt", "link-out.txt"] {
        let (code, msg) = err(call(
            &rig.root,
            result_req_artifact("n1", &token, "t1", c1.attempt, &digest, Some(link)),
        ));
        assert_eq!(code, abi::EINVAL, "符号链接制品必须拒绝: {link}");
        assert!(msg.contains("artifact"), "符号链接文案必须含 artifact: {msg}");
        assert!(msg.contains("path"), "符号链接文案必须含 path: {msg}");
        assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Dispatched);
    }

    // 普通文件仍可正常结算
    match call(
        &rig.root,
        result_req_artifact("n1", &token, "t1", c1.attempt, &digest, Some("out/ok.txt")),
    ) {
        Response::TaskResult { status, .. } => assert_eq!(status, TaskResultStatus::Accepted),
        other => panic!("合法制品应接受，得到 {other:?}"),
    }
    assert_eq!(rig.snapshot().tasks["t1"].state, TaskState::Completed);
}

#[test]
fn constructor_does_not_open_default_memory_root_and_bad_store_fails_closed() {
    let dir = tmp_dir("mem-root");
    let svc = FactoryService::new(
        FakeRuntime::default(),
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("构造器不应打开/探测默认记忆根");
    assert_eq!(
        svc.memory_root,
        PathBuf::from(factoryd::DEFAULT_MEMORY_ROOT),
        "构造字段仍记录默认根，直到 with_memory_root 显式覆盖"
    );

    // 损坏记忆根（坏 JSON）→ with_memory_root 构造失败 fail-closed
    let bad = dir.join("bad-memory");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join("bob.json"), "{ not json").unwrap();
    assert!(
        svc.with_memory_root(&bad).is_err(),
        "损坏的记忆根必须在构造期 fail-closed"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn memory_is_isolated_per_principal_exportable_deletable_and_persistent() {
    let rig = Rig::new("memory", 60_000, 60_000);
    let dev_digest = factory_toolbus::sha256::sha256_hex(b"dev-memory-1");

    // 用户 A（dev）写入自己的记忆：principal 缺省取 caller actor
    let first = match call(
        &rig.dev,
        Request::MemoryPut { principal: None, content: "dev-memory-1".into() },
    ) {
        Response::MemoryStored(record) => record,
        other => panic!("MemoryPut 失败: {other:?}"),
    };
    assert_eq!(first.digest, dev_digest);
    assert!(first.id.starts_with("m-"), "记录 ID 必须为 m-<毫秒>-<序数>: {}", first.id);
    assert!(matches!(
        call(
            &rig.dev,
            Request::MemoryPut { principal: Some("dev".into()), content: "dev-memory-2".into() }
        ),
        Response::MemoryStored(_)
    ));

    // 用户 A 列出/导出自己的记忆：含 digest 且按 created_at 升序
    let listed = match call(&rig.dev, Request::MemoryList { principal: None }) {
        Response::MemoryRecords(records) => records,
        other => panic!("MemoryList 失败: {other:?}"),
    };
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].digest, dev_digest);
    match call(&rig.dev, Request::MemoryExport { principal: None }) {
        Response::MemoryExported { principal, records, export } => {
            assert_eq!(principal, "dev");
            assert_eq!(records.len(), 2);
            let value: serde_json::Value = serde_json::from_str(&export).unwrap();
            assert_eq!(value["principal"], "dev");
            assert_eq!(value["records"][0]["digest"], dev_digest);
            assert_eq!(value["records"][1]["content"], "dev-memory-2");
        }
        other => panic!("MemoryExport 失败: {other:?}"),
    }

    // 用户 B（ops）访问 A 的记忆 → EPERM；Architect 亦非 Admin → EPERM
    for (sock, tag) in [(&rig.ops, "ops"), (&rig.arch, "arch")] {
        let (code, msg) = err(call(sock, Request::MemoryList { principal: Some("dev".into()) }));
        assert_eq!(code, abi::EPERM, "{tag} 访问他人记忆必须 EPERM");
        assert!(msg.contains("主体隔离") || msg.contains("不得访问"), "{msg}");
        let (code, _) = err(call(
            sock,
            Request::MemoryPut { principal: Some("dev".into()), content: "x".into() },
        ));
        assert_eq!(code, abi::EPERM);
        let (code, _) = err(call(sock, Request::MemoryExport { principal: Some("dev".into()) }));
        assert_eq!(code, abi::EPERM);
        let (code, _) = err(call(
            sock,
            Request::MemoryDelete { principal: Some("dev".into()), id: first.id.clone() },
        ));
        assert_eq!(code, abi::EPERM);
    }
    // B 自己的记忆为空（与 A 隔离）
    match call(&rig.ops, Request::MemoryList { principal: None }) {
        Response::MemoryRecords(records) => assert!(records.is_empty()),
        other => panic!("ops 自己的记忆列表失败: {other:?}"),
    }

    // Admin 可代办指定主体
    match call(&rig.root, Request::MemoryList { principal: Some("dev".into()) }) {
        Response::MemoryRecords(records) => assert_eq!(records.len(), 2),
        other => panic!("Admin 代办列表失败: {other:?}"),
    }
    assert!(matches!(
        call(
            &rig.root,
            Request::MemoryPut { principal: Some("dev".into()), content: "admin-for-dev".into() }
        ),
        Response::MemoryStored(_)
    ));
    match call(&rig.dev, Request::MemoryList { principal: None }) {
        Response::MemoryRecords(records) => assert_eq!(records.len(), 3),
        other => panic!("dev 列表失败: {other:?}"),
    }

    // 非法主体/越界内容拒绝
    assert_eq!(
        err(call(
            &rig.root,
            Request::MemoryPut { principal: Some("../escape".into()), content: "x".into() }
        ))
        .0,
        abi::EINVAL
    );
    assert_eq!(
        err(call(&rig.dev, Request::MemoryPut { principal: None, content: "   ".into() })).0,
        abi::EINVAL
    );
    let too_big = "x".repeat(64 * 1024 + 1);
    assert_eq!(
        err(call(&rig.dev, Request::MemoryPut { principal: None, content: too_big })).0,
        abi::EINVAL
    );

    // 删除：真删并立即更新文件
    match call(
        &rig.dev,
        Request::MemoryDelete { principal: None, id: first.id.clone() },
    ) {
        Response::MemoryDeleted { id, deleted } => {
            assert_eq!(id, first.id);
            assert!(deleted);
        }
        other => panic!("MemoryDelete 失败: {other:?}"),
    }
    match call(
        &rig.dev,
        Request::MemoryDelete { principal: None, id: first.id.clone() },
    ) {
        Response::MemoryDeleted { deleted, .. } => assert!(!deleted, "重复删除应返回 false"),
        other => panic!("重复 MemoryDelete 得到 {other:?}"),
    }
    match call(&rig.dev, Request::MemoryList { principal: None }) {
        Response::MemoryRecords(records) => {
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|r| r.id != first.id));
        }
        other => panic!("删除后列表失败: {other:?}"),
    }
    let disk = rig.dir.join("memory/dev.json");
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&disk).unwrap()).unwrap();
    assert_eq!(on_disk["principal"], "dev");
    let disk_records = on_disk["records"].as_array().unwrap();
    assert_eq!(disk_records.len(), 2);
    assert!(
        disk_records.iter().all(|r| r["content"] != "dev-memory-1"),
        "删除必须落到文件（真删）"
    );

    // 记忆与快照均不进 WAL（个人数据独立文件化）
    let wal_text =
        std::fs::read_to_string(rig.dir.join("factory.state.wal.jsonl")).unwrap_or_default();
    assert!(!wal_text.contains("dev-memory-2"), "记忆内容不得进 WAL: {wal_text}");
    assert!(!wal_text.contains("admin-for-dev"), "记忆内容不得进 WAL: {wal_text}");

    // 重启（h1 风格）后记忆仍在（文件化持久）
    let (restarted, sock) = rig.rebuild(60_000, 60_000);
    match call(&sock, Request::MemoryList { principal: Some("dev".into()) }) {
        Response::MemoryRecords(records) => {
            assert_eq!(records.len(), 2, "重启后记忆必须仍在");
            assert!(records.iter().any(|r| r.content == "dev-memory-2"));
            assert!(records.iter().any(|r| r.content == "admin-for-dev"));
            assert!(records.iter().all(|r| r.id != first.id));
        }
        other => panic!("重启后 MemoryList 失败: {other:?}"),
    }
    assert!(restarted.lock().unwrap().memory_root == rig.dir.join("memory"));
}

#[path = "common/node_work.rs"]
mod node_work;
