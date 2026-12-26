//! 13.1 交付与运维中心 daemon 集成测试：发布环境 / 回退点 / 计划审批视图 / 批次 /
//! 实际回执裁定 / 漂移暂停 / 授权回退 / 重启恢复 / 角色门禁与可见域。
//! UDS 真实连接；临时目录按 pid + 序号 + 纳秒唯一。
//!
//! 状态机口径：回执只在批次为 `Active` 时驱动批次迁移（Expand→Completed /
//! 缺报时继续收集，其余 Freeze→Frozen / Pause→Paused）；`Frozen` 批次补回执只记录不迁移，需
//! `Frozen→Active`（attempt + 1）重投后按新尝试号重判。

use factory_core::governance::ActorRole;
use factory_core::rollout::{
    BatchRecord, BatchState, BatchVerdict, EnvStage, EnvState, EnvironmentRecord, PlanRecord,
    PlanState, RollbackPoint, RolloutReceipt,
};
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::now_ms;
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest as Request, FactoryResponse as Response, FactoryService};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// 交付测试不真的拉起 Agent。
struct FakeRuntime;
impl RuntimeClient for FakeRuntime {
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

type Svc = FactoryService<FakeRuntime>;

fn tmp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    // 直接放 /tmp：UDS 路径有 SUN_LEN（104）上限，不能使用过长的临时目录名。
    let dir = PathBuf::from("/tmp").join(format!("rr-{tag}-{}-{seq}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_svc(dir: &Path, memberships: Option<&Path>) -> Svc {
    let svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    let svc = match memberships {
        Some(path) => svc.with_memberships(path).expect("成员关系表可加载"),
        None => svc,
    };
    let mut svc = svc
        .with_memory_root(&dir.join("memory"))
        .expect("测试记忆目录可打开");
    svc.gateway_ledger_path = dir.join("ledger.json");
    svc.actors = ActorDirectory::from_entries(vec![
        (1001, "arch".into(), ActorRole::Architect),
        (1002, "dev".into(), ActorRole::Developer),
        (1003, "ops".into(), ActorRole::OpsEngineer),
        (1004, "user".into(), ActorRole::EndUser),
    ])
    .expect("测试身份表可加载");
    svc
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
    dir: PathBuf,
    root: PathBuf,
    arch: PathBuf,
    dev: PathBuf,
    ops: PathBuf,
    user: PathBuf,
    svc: Arc<Mutex<Svc>>,
    memberships_path: Option<PathBuf>,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Self::build_rig(tag, None)
    }

    fn with_memberships(tag: &str) -> Rig {
        let dir = tmp_dir(tag);
        let memberships_path = dir.join("memberships.toml");
        let orgs = "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
                    [[organization]]\nid = \"beta\"\ndepartments = [\"dept-b\"]\n";
        let dev = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"dev\"\npost = \"dev\"\nnot_before = 0\npolicy_version = 1\n";
        let user = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"user\"\npost = \"qa\"\nnot_before = 0\npolicy_version = 1\n";
        std::fs::write(&memberships_path, format!("{orgs}{dev}{user}")).unwrap();
        // dir 已存在，复用该目录起服务
        let svc = Arc::new(Mutex::new(build_svc(&dir, Some(&memberships_path))));
        let (root, arch, dev, ops, user) = Self::serve_sockets(&dir, svc.clone());
        Rig {
            dir,
            root,
            arch,
            dev,
            ops,
            user,
            svc,
            memberships_path: Some(memberships_path),
        }
    }

    fn build_rig(tag: &str, memberships_path: Option<PathBuf>) -> Rig {
        let dir = tmp_dir(tag);
        let svc = Arc::new(Mutex::new(build_svc(&dir, memberships_path.as_deref())));
        let (root, arch, dev, ops, user) = Self::serve_sockets(&dir, svc.clone());
        Rig { dir, root, arch, dev, ops, user, svc, memberships_path }
    }

    fn serve_sockets(
        dir: &Path,
        svc: Arc<Mutex<Svc>>,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
        let root = dir.join("r.sock");
        let arch = dir.join("a.sock");
        let dev = dir.join("d.sock");
        let ops = dir.join("o.sock");
        let user = dir.join("u.sock");
        serve(&root, svc.clone(), UdsCaller::root(None));
        serve(&arch, svc.clone(), UdsCaller { uid: 1001, gid: 1001, pid: None });
        serve(&dev, svc.clone(), UdsCaller { uid: 1002, gid: 1002, pid: None });
        serve(&ops, svc.clone(), UdsCaller { uid: 1003, gid: 1003, pid: None });
        serve(&user, svc.clone(), UdsCaller { uid: 1004, gid: 1004, pid: None });
        (root, arch, dev, ops, user)
    }

    /// 重启用同一状态目录重建服务（h1 风格），返回新服务与新的 root 套接字。
    fn rebuild(&self) -> (Arc<Mutex<Svc>>, PathBuf) {
        let svc = Arc::new(Mutex::new(build_svc(&self.dir, self.memberships_path.as_deref())));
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
            call(sock, Request::SpaceCreate(space("proj", SpaceKind::Project, Some("dept"), 500))),
            Response::Ok
        ),
        "项目空间创建失败"
    );
}

fn seed_org_spaces(sock: &Path) {
    for (id, kind, parent) in [
        ("dept-a", SpaceKind::Department, None),
        ("dept-b", SpaceKind::Department, None),
        ("proj-a", SpaceKind::Project, Some("dept-a")),
        ("proj-b", SpaceKind::Project, Some("dept-b")),
    ] {
        let sp = space(id, kind, parent, 1_000_000);
        assert!(matches!(call(sock, Request::SpaceCreate(sp)), Response::Ok), "创建空间 {id} 失败");
    }
}

fn env_record(env_id: &str, space_id: &str) -> EnvironmentRecord {
    EnvironmentRecord {
        env_id: env_id.into(),
        organization: "alpha".into(),
        space_id: space_id.into(),
        name: format!("环境 {env_id}"),
        stage: EnvStage::Test,
    }
}

fn rp_record(point_id: &str, env_id: &str, verified: bool) -> RollbackPoint {
    RollbackPoint {
        point_id: point_id.into(),
        env_id: env_id.into(),
        artifact_digest: "art-v1".into(),
        version_label: "v1".into(),
        verified,
        verified_by: if verified { "fake".into() } else { String::new() },
        verified_at_ms: if verified { 123 } else { 0 },
    }
}

fn env_state(env_id: &str, database: &str) -> EnvState {
    EnvState {
        env_id: env_id.into(),
        cluster: "c1".into(),
        network: "n1".into(),
        config: "cfg1".into(),
        storage: "s1".into(),
        database: database.into(),
    }
}

fn target_state(env_id: &str) -> EnvState {
    env_state(env_id, "d1")
}

fn plan_record(plan_id: &str, env_id: &str, rollback_point_id: &str, targets: &[&str]) -> PlanRecord {
    PlanRecord {
        plan_id: plan_id.into(),
        organization: "alpha".into(),
        space_id: "proj".into(),
        env_id: env_id.into(),
        artifact_digest: "art-v2".into(),
        version_label: "v2".into(),
        change_diff: "升级到 v2".into(),
        submitted_by: "forged-submitter".into(),
        approved_by: "forged-approver".into(),
        approved_at_ms: 111,
        approval_valid_until_ms: 222,
        rollback_point_id: rollback_point_id.into(),
        target_state: target_state(env_id),
        device_group: "edge".into(),
        targets: targets.iter().map(|t| t.to_string()).collect(),
        plan_digest: "forged-digest".into(),
        state: PlanState::Approved,
    }
}

fn plan_record_in(
    plan_id: &str,
    space_id: &str,
    env_id: &str,
    rollback_point_id: &str,
    targets: &[&str],
) -> PlanRecord {
    let mut plan = plan_record(plan_id, env_id, rollback_point_id, targets);
    plan.space_id = space_id.into();
    plan
}

fn batch_record(
    batch_id: &str,
    plan_id: &str,
    env_id: &str,
    targets: &[&str],
    attempt: u32,
) -> BatchRecord {
    BatchRecord {
        batch_id: batch_id.into(),
        plan_id: plan_id.into(),
        env_id: env_id.into(),
        device_group: "edge".into(),
        targets: targets.iter().map(|t| t.to_string()).collect(),
        attempt,
        state: BatchState::Planned,
        reason: Some("forged".into()),
    }
}

fn receipt_record(
    device_id: &str,
    batch_id: &str,
    plan_digest: &str,
    attempt: u32,
    healthy: bool,
    offline: bool,
    version: &str,
) -> RolloutReceipt {
    RolloutReceipt {
        device_id: device_id.into(),
        batch_id: batch_id.into(),
        plan_digest: plan_digest.into(),
        artifact_digest: "art-v2".into(),
        attempt,
        healthy,
        offline,
        version: version.into(),
        at_ms: 1000,
    }
}

fn fresh_receipt(mut receipt: RolloutReceipt) -> RolloutReceipt {
    receipt.at_ms = now_ms();
    receipt
}

fn expect_err(resp: Response) -> String {
    match resp {
        Response::Err { message, .. } => message,
        other => panic!("应当被拒绝: {other:?}"),
    }
}

fn expect_eperm(resp: Response) -> String {
    match resp {
        Response::Err { code, message } => {
            assert_eq!(code, abi::EPERM, "应返回 EPERM: {message}");
            message
        }
        other => panic!("应当被拒绝: {other:?}"),
    }
}

/// 登记环境与已验证回退点（Admin 环境设置 + Ops 回退点设置）。
fn seed_env_rp(rig: &Rig, env_id: &str, point_id: &str) -> RollbackPoint {
    match call(
        &rig.root,
        Request::RolloutEnvironmentSet { environment: env_record(env_id, "proj") },
    ) {
        Response::RolloutEnvironment(env) => assert_eq!(env.env_id, env_id),
        other => panic!("环境设置失败: {other:?}"),
    }
    match call(
        &rig.ops,
        Request::RolloutRollbackPointSet { point: rp_record(point_id, env_id, true) },
    ) {
        Response::RolloutRollbackPoint(point) => {
            assert!(point.verified);
            point
        }
        other => panic!("回退点设置失败: {other:?}"),
    }
}

/// Architect 提交计划 → Ops 批准（批准有效期 1 小时）。
fn submit_and_approve_plan(
    rig: &Rig,
    plan_id: &str,
    env_id: &str,
    rollback_point_id: &str,
    targets: &[&str],
) -> PlanRecord {
    let submitted = match call(
        &rig.arch,
        Request::RolloutPlanSubmit { plan: plan_record(plan_id, env_id, rollback_point_id, targets) },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("计划提交失败: {other:?}"),
    };
    assert_eq!(submitted.state, PlanState::Draft);
    let valid_until = now_ms() + 3_600_000;
    match call(
        &rig.ops,
        Request::RolloutPlanApprove { plan_id: plan_id.into(), valid_until_ms: valid_until },
    ) {
        Response::RolloutPlan(plan) => {
            assert_eq!(plan.state, PlanState::Approved);
            assert_eq!(plan.approved_by, "ops");
            plan
        }
        other => panic!("计划批准失败: {other:?}"),
    }
}

/// Admin 创建批次（与批准者 Ops 分离）→ 返回 Active 批次。
fn create_active_batch(
    rig: &Rig,
    batch_id: &str,
    plan: &PlanRecord,
    targets: &[&str],
    attempt: u32,
) -> BatchRecord {
    match call(
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record(batch_id, &plan.plan_id, &plan.env_id, targets, attempt),
        },
    ) {
        Response::RolloutBatch(batch) => {
            assert_eq!(batch.state, BatchState::Active);
            batch
        }
        other => panic!("批次创建失败: {other:?}"),
    }
}

fn record_receipt_on(
    sock: &Path,
    receipt: RolloutReceipt,
) -> (BatchVerdict, BatchRecord, RolloutReceipt) {
    match call(sock, Request::RolloutReceiptRecord { receipt }) {
        Response::RolloutReceipt { receipt, verdict, batch } => (verdict, batch, receipt),
        other => panic!("回执记录失败: {other:?}"),
    }
}

fn record_receipt_on_rig(
    rig: &Rig,
    receipt: RolloutReceipt,
) -> (BatchVerdict, BatchRecord, RolloutReceipt) {
    record_receipt_on(&rig.root, receipt)
}

/// 缺报时扩批被冻结，当前尝试仍可继续收集。测试冻结补录时由运维明确停止本轮。
fn freeze_partial(sock: &Path, batch: BatchRecord, verdict: &BatchVerdict) -> BatchRecord {
    assert_eq!(batch.state, BatchState::Active);
    let BatchVerdict::Freeze(reason) = verdict else { panic!("缺报应冻结扩批: {verdict:?}") };
    assert!(reason.starts_with("missing: "));
    match call(sock, Request::RolloutBatchState {
        batch_id: batch.batch_id, state: BatchState::Frozen, reason: Some(reason.clone()),
    }) {
        Response::RolloutBatch(b) => b,
        other => panic!("冻结本轮失败: {other:?}"),
    }
}

// —— 1. 计划视图与发布窗口 ——

#[test]
fn plan_view_gates_and_shows_release_window() {
    let rig = Rig::new("t1-view");
    seed_spaces(&rig.root);

    // Admin 设置发布环境
    let env = env_record("env1", "proj");
    match call(&rig.root, Request::RolloutEnvironmentSet { environment: env.clone() }) {
        Response::RolloutEnvironment(got) => assert_eq!(got, env),
        other => panic!("环境设置失败: {other:?}"),
    }

    // Ops 提交伪造 verified_by/verified_at_ms 的回退点 → 归一化为 actor/now_ms
    let mut forged = rp_record("rp1", "env1", true);
    forged.verified_by = "fake".into();
    forged.verified_at_ms = 9;
    let placed = match call(&rig.ops, Request::RolloutRollbackPointSet { point: forged }) {
        Response::RolloutRollbackPoint(point) => point,
        other => panic!("回退点设置失败: {other:?}"),
    };
    assert!(placed.verified);
    assert_eq!(placed.verified_by, "ops", "验真者必须绑定调用方");
    assert_ne!(placed.verified_at_ms, 9, "验真时间必须绑定 now_ms");

    // Architect 提交伪造 submitted_by/approved_by/plan_digest/state 的计划 → 归一化
    let submitted = match call(
        &rig.arch,
        Request::RolloutPlanSubmit { plan: plan_record("plan1", "env1", "rp1", &["d1"]) },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("计划提交失败: {other:?}"),
    };
    assert_eq!(submitted.submitted_by, "arch");
    assert_eq!(submitted.state, PlanState::Draft);
    assert_eq!(submitted.approved_by, "");
    assert_eq!(submitted.approved_at_ms, 0);
    assert_eq!(submitted.approval_valid_until_ms, 0);
    let expected_digest = factory_core::rollout::plan_digest_of(&submitted);
    assert_eq!(submitted.plan_digest, expected_digest, "审批摘要必须重算");
    assert_ne!(submitted.plan_digest, "forged-digest");

    // Ops 批准
    let valid_until = now_ms() + 3_600_000;
    let approved = match call(
        &rig.ops,
        Request::RolloutPlanApprove { plan_id: "plan1".into(), valid_until_ms: valid_until },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("计划批准失败: {other:?}"),
    };
    assert_eq!(approved.state, PlanState::Approved);
    assert_eq!(approved.approved_by, "ops");
    assert_eq!(approved.approval_valid_until_ms, valid_until);
    assert_eq!(
        approved.plan_digest,
        factory_core::rollout::plan_digest_of(&approved),
        "批准者/状态不进入审批摘要"
    );

    // 计划视图（发布窗口）：目标环境 / 变更差异 / 批准者 / 计划摘要 / 回退点
    let view = match call(&rig.root, Request::RolloutPlanView { plan_id: "plan1".into() }) {
        Response::RolloutPlanView(view) => view,
        other => panic!("计划视图失败: {other:?}"),
    };
    assert_eq!(view.plan.plan_id, "plan1");
    assert_eq!(view.plan.change_diff, "升级到 v2");
    assert_eq!(view.plan.approved_by, "ops");
    assert_eq!(view.plan.plan_digest, expected_digest);
    assert_eq!(view.environment.as_ref().map(|e| e.env_id.as_str()), Some("env1"));
    let point = view.rollback_point.expect("视图应带回退点");
    assert!(point.verified);
    assert_eq!(point.verified_by, "ops");

    // 未验证回退点：verified=false 归一化为清空验真字段；batch create 拒绝且不落盘
    let mut unverified = rp_record("rp2", "env1", false);
    unverified.verified_by = "should-clear".into();
    unverified.verified_at_ms = 77;
    let cleared = match call(&rig.ops, Request::RolloutRollbackPointSet { point: unverified }) {
        Response::RolloutRollbackPoint(point) => point,
        other => panic!("回退点设置失败: {other:?}"),
    };
    assert!(!cleared.verified);
    assert_eq!(cleared.verified_by, "");
    assert_eq!(cleared.verified_at_ms, 0);
    let _plan2 = submit_and_approve_plan(&rig, "plan2", "env1", "rp2", &["d1"]);
    // 批准者为 Ops，批次由 Admin（root）创建以避开执行者=批准者
    let err = expect_err(call(
        &rig.root,
        Request::RolloutBatchCreate { batch: batch_record("b2", "plan2", "env1", &["d1"], 1) },
    ));
    assert!(err.contains("rollback-point"), "未验证回退点应拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan2".into() }) {
        Response::RolloutBatches(list) => assert!(list.is_empty(), "拒绝后不得落盘批次"),
        other => panic!("{other:?}"),
    }

    // 同 id 回退点覆盖为 verified:true（可从未验证 → 已验证）→ 批次创建成功 Active
    let verified = match call(
        &rig.ops,
        Request::RolloutRollbackPointSet { point: rp_record("rp2", "env1", true) },
    ) {
        Response::RolloutRollbackPoint(point) => point,
        other => panic!("{other:?}"),
    };
    assert!(verified.verified);
    assert_eq!(verified.verified_by, "ops");
    let batch = match call(
        &rig.root,
        Request::RolloutBatchCreate { batch: batch_record("b2", "plan2", "env1", &["d1"], 1) },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("{other:?}"),
    };
    assert_eq!(batch.state, BatchState::Active);
    assert_eq!(batch.attempt, 1);
    assert_eq!(batch.reason, None, "请求的伪造 reason 必须被清空");
}

// —— 2. 审批不变量与执行分离 ——

#[test]
fn approval_invariants_and_execution_separation() {
    let rig = Rig::new("t2-sep");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");

    // Admin 提交计划后自行批准 → 自批拒绝（separation）
    let submitted = match call(
        &rig.root,
        Request::RolloutPlanSubmit { plan: plan_record("plan-self", "env1", "rp1", &["d1"]) },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("{other:?}"),
    };
    assert_eq!(submitted.submitted_by, "root");
    let err = expect_err(call(
        &rig.root,
        Request::RolloutPlanApprove {
            plan_id: "plan-self".into(),
            valid_until_ms: now_ms() + 60_000,
        },
    ));
    assert!(err.contains("separation"), "自批必须拒绝: {err}");
    match call(&rig.root, Request::RolloutPlanView { plan_id: "plan-self".into() }) {
        Response::RolloutPlanView(view) => {
            assert_eq!(view.plan.state, PlanState::Draft, "自批被拒不得改状态");
            assert_eq!(view.plan.approved_by, "");
        }
        other => panic!("{other:?}"),
    }

    // Ops 批准后，Ops 自己创建批次 → 执行者=批准者拒绝（separation）
    let approved = match call(
        &rig.ops,
        Request::RolloutPlanApprove {
            plan_id: "plan-self".into(),
            valid_until_ms: now_ms() + 60_000,
        },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("{other:?}"),
    };
    assert_eq!(approved.state, PlanState::Approved);
    let err = expect_err(call(
        &rig.ops,
        Request::RolloutBatchCreate {
            batch: batch_record("b-self", "plan-self", "env1", &["d1"], 1),
        },
    ));
    assert!(err.contains("separation"), "执行者=批准者必须拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-self".into() }) {
        Response::RolloutBatches(list) => assert!(list.is_empty(), "拒绝后不得落盘批次"),
        other => panic!("{other:?}"),
    }

    // 提交者也不能执行，换用 Architect 提交、Ops 批准的计划验证 Admin 正例。
    assert!(denied_unchanged(&rig, &rig.root, Request::RolloutBatchCreate {
        batch: batch_record("b-self", "plan-self", "env1", &["d1"], 1),
    }).contains("separation"));
    submit_and_approve_plan(&rig, "plan-separated", "env1", "rp1", &["d1"]);
    // Admin（与提交者和批准者均不同）创建批次 → Ok
    let batch = match call(
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record("b-self", "plan-separated", "env1", &["d1"], 1),
        },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("Admin 创建批次应成功: {other:?}"),
    };
    assert_eq!(batch.state, BatchState::Active);

    // valid_until_ms 不晚于批准时间 → core 期限拒绝
    assert!(matches!(
        call(
            &rig.root,
            Request::RolloutPlanSubmit { plan: plan_record("plan-exp", "env1", "rp1", &["d1"]) },
        ),
        Response::RolloutPlan(_)
    ));
    let past = now_ms().saturating_sub(1_000);
    let err = expect_err(call(
        &rig.ops,
        Request::RolloutPlanApprove { plan_id: "plan-exp".into(), valid_until_ms: past },
    ));
    assert!(
        err.contains("有效期") || err.contains("valid_until_ms"),
        "过期批准必须拒绝: {err}"
    );
    match call(&rig.root, Request::RolloutPlanView { plan_id: "plan-exp".into() }) {
        Response::RolloutPlanView(view) => {
            assert_eq!(view.plan.state, PlanState::Draft, "批准被拒不得落盘");
            assert_eq!(view.plan.approved_by, "");
        }
        other => panic!("{other:?}"),
    }
    // 审批已批准但执行时已过期的路径属时间敏感（core 已测），daemon 级泊车。
}

// —— 3. 回执裁定驱动批次状态 ——

#[test]
fn receipt_verdicts_drive_batch_state() {
    let rig = Rig::new("t3-receipts");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");

    // (a) 2 目标批次：一 healthy → Freeze(missing) 后显式冻结；Frozen 期间补/预置 attempt=2 回执不迁移；
    //     Frozen→Active（attempt+1）后 attempt=2 双 healthy → Expand → Completed。
    let plan_a = submit_and_approve_plan(&rig, "plan-a", "env1", "rp1", &["d1", "d2"]);
    let digest_a = plan_a.plan_digest.clone();
    let _batch_a = create_active_batch(&rig, "b-a", &plan_a, &["d1", "d2"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-a", &digest_a, 1, true, false, "v2"));
    match &verdict {
        BatchVerdict::Freeze(reason) => {
            assert!(reason.contains("missing") && reason.contains("d2"), "缺回执原因: {reason}");
        }
        other => panic!("期望 Freeze(missing): {other:?}"),
    }
    let batch = freeze_partial(&rig.root, batch, &verdict);
    assert_eq!(batch.state, BatchState::Frozen);
    let reason = batch.reason.clone().unwrap_or_default();
    assert!(reason.contains("missing") && reason.contains("d2"), "冻结原因: {reason}");
    // Frozen 期间预置 attempt=2 两条 healthy 回执：只落回执不迁移
    for device in ["d1", "d2"] {
        let (verdict, batch, _) = record_receipt_on_rig(
            &rig,
            receipt_record(device, "b-a", &digest_a, 2, true, false, "v2"),
        );
        assert_eq!(verdict, BatchVerdict::Freeze("missing: d2".into()));
        assert_eq!(batch.state, BatchState::Frozen);
        assert_eq!(batch.attempt, 1, "Frozen 期间不得推进尝试号");
    }
    // Frozen→Active：重投同批次，attempt + 1
    let active = match call(
        &rig.root,
        Request::RolloutBatchState {
            batch_id: "b-a".into(),
            state: BatchState::Active,
            reason: None,
        },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("{other:?}"),
    };
    assert_eq!(active.state, BatchState::Active);
    assert_eq!(active.attempt, 2);
    // 必须在正式激活后分别收到两台的证据；预置回执不计数。
    let (partial, current, _) = record_receipt_on_rig(&rig,
        fresh_receipt(receipt_record("d1", "b-a", &digest_a, 2, true, false, "v2")));
    assert_eq!(partial, BatchVerdict::Freeze("missing: d2".into()));
    assert_eq!(current.state, BatchState::Active);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, fresh_receipt(receipt_record("d2", "b-a", &digest_a, 2, true, false, "v2")));
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Completed);
    assert_eq!(batch.attempt, 2);

    // (b) offline 回执 → Frozen 含 offline
    let plan_b = submit_and_approve_plan(&rig, "plan-b", "env1", "rp1", &["d1"]);
    let digest_b = plan_b.plan_digest.clone();
    let _batch_b = create_active_batch(&rig, "b-b", &plan_b, &["d1"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-b", &digest_b, 1, false, true, "v2"));
    match &verdict {
        BatchVerdict::Freeze(reason) => assert!(reason.contains("offline"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(batch.state, BatchState::Frozen);
    assert!(batch.reason.as_deref().unwrap_or("").contains("offline"));

    // (c) offline && healthy → Err 含 offline 且不落盘
    let plan_c = submit_and_approve_plan(&rig, "plan-c", "env1", "rp1", &["d1"]);
    let digest_c = plan_c.plan_digest.clone();
    let _batch_c = create_active_batch(&rig, "b-c", &plan_c, &["d1"], 1);
    let before_receipts = rig.svc.lock().unwrap().snapshot().rollouts.receipts.len();
    let err = expect_err(call(
        &rig.root,
        Request::RolloutReceiptRecord {
            receipt: receipt_record("d1", "b-c", &digest_c, 1, true, true, "v2"),
        },
    ));
    assert!(err.contains("offline"), "离线成功回执必须拒绝: {err}");
    let snapshot = rig.svc.lock().unwrap().snapshot();
    assert_eq!(snapshot.rollouts.receipts.len(), before_receipts, "拒绝的回执不得落盘");
    assert_eq!(
        snapshot.rollouts.batches.get("b-c").map(|b| b.state),
        Some(BatchState::Active),
        "拒绝的回执不得改变批次状态"
    );

    // (d) 冲突回执（同 device/batch/attempt 不同 version）→ Paused 含 receipt-conflict
    let plan_d = submit_and_approve_plan(&rig, "plan-d", "env1", "rp1", &["d1"]);
    let digest_d = plan_d.plan_digest.clone();
    let _batch_d = create_active_batch(&rig, "b-d", &plan_d, &["d1"], 1);
    let paused = match call(
        &rig.root,
        Request::RolloutBatchState {
            batch_id: "b-d".into(),
            state: BatchState::Paused,
            reason: Some("pause-test".into()),
        },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("{other:?}"),
    };
    assert_eq!(paused.state, BatchState::Paused);
    // Paused 期间落两条冲突回执：均只记录不迁移、不覆盖原因
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-d", &digest_d, 1, true, false, "v2"));
    assert_eq!(verdict, BatchVerdict::Expand, "单条健康回执单独看是 Expand");
    assert_eq!(batch.state, BatchState::Paused);
    assert_eq!(batch.reason.as_deref(), Some("pause-test"));
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-d", &digest_d, 1, true, false, "v9"));
    match &verdict {
        BatchVerdict::Pause(reason) => assert!(reason.contains("receipt-conflict"), "{reason}"),
        other => panic!("期望 Pause(receipt-conflict): {other:?}"),
    }
    assert_eq!(batch.state, BatchState::Paused);
    assert_eq!(batch.reason.as_deref(), Some("pause-test"));
    // 重新激活后重复触发裁定（幂等重放 same receipt）→ Active 迁移到 Paused(冲突)
    assert!(matches!(
        call(
            &rig.root,
            Request::RolloutBatchState {
                batch_id: "b-d".into(),
                state: BatchState::Active,
                reason: None,
            },
        ),
        Response::RolloutBatch(_)
    ));
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-d", &digest_d, 1, true, false, "v2"));
    match &verdict {
        BatchVerdict::Pause(reason) => assert!(reason.contains("receipt-conflict"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(batch.state, BatchState::Paused);
    assert!(batch.reason.as_deref().unwrap_or("").contains("receipt-conflict"));

    // (e) 错误版本回执 → Frozen 含 version-drift
    let plan_e = submit_and_approve_plan(&rig, "plan-e", "env1", "rp1", &["d1"]);
    let digest_e = plan_e.plan_digest.clone();
    let _batch_e = create_active_batch(&rig, "b-e", &plan_e, &["d1"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-e", &digest_e, 1, true, false, "v9"));
    match &verdict {
        BatchVerdict::Freeze(reason) => assert!(reason.contains("version-drift"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(batch.state, BatchState::Frozen);
    assert!(batch.reason.as_deref().unwrap_or("").contains("version-drift"));

    // (f) 失败回执 → Frozen 含 failed
    let plan_f = submit_and_approve_plan(&rig, "plan-f", "env1", "rp1", &["d1"]);
    let digest_f = plan_f.plan_digest.clone();
    let _batch_f = create_active_batch(&rig, "b-f", &plan_f, &["d1"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-f", &digest_f, 1, false, false, "v2"));
    match &verdict {
        BatchVerdict::Freeze(reason) => assert!(reason.contains("failed"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(batch.state, BatchState::Frozen);
    assert!(batch.reason.as_deref().unwrap_or("").contains("failed"));
}

// —— 4. 冻结批次重投同批次与重试游标 ——

#[test]
fn frozen_batch_retries_same_batch_with_next_attempt() {
    let rig = Rig::new("t4-retry");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "plan-r", "env1", "rp1", &["d1", "d2"]);
    let digest = plan.plan_digest.clone();
    let _batch = create_active_batch(&rig, "b-r", &plan, &["d1", "d2"], 1);

    // 首个 attempt=1 回执缺 d2 → Freeze(missing) 后显式冻结
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-r", &digest, 1, true, false, "v2"));
    match &verdict {
        BatchVerdict::Freeze(reason) => {
            assert!(reason.contains("missing") && reason.contains("d2"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    let batch = freeze_partial(&rig.root, batch, &verdict);
    assert_eq!(batch.state, BatchState::Frozen);
    let frozen_reason = batch.reason.clone().unwrap_or_default();
    assert!(frozen_reason.contains("missing") && frozen_reason.contains("d2"));

    // 补 attempt=1 的第二条 healthy → 裁定 Expand 但 Frozen 不迁移（被忽略，仍 Frozen missing）
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d2", "b-r", &digest, 1, true, false, "v2"));
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Frozen, "Frozen 批次补回执不自动迁移");
    assert_eq!(batch.reason.as_deref(), Some(frozen_reason.as_str()), "仍保持 Frozen missing");
    assert_eq!(batch.attempt, 1);

    // 预置 attempt=2 双 healthy 回执（Frozen 期间只记录；裁定仍按当前 attempt=1）
    for device in ["d1", "d2"] {
        let (verdict, batch, _) = record_receipt_on_rig(
            &rig,
            receipt_record(device, "b-r", &digest, 2, true, false, "v2"),
        );
        assert_eq!(verdict, BatchVerdict::Expand, "attempt=1 已齐，尝试号仍为 1");
        assert_eq!(batch.state, BatchState::Frozen);
        assert_eq!(batch.attempt, 1);
    }

    // Frozen→Active：回滚复测后重投同批次，attempt + 1
    let active = match call(
        &rig.root,
        Request::RolloutBatchState {
            batch_id: "b-r".into(),
            state: BatchState::Active,
            reason: None,
        },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("{other:?}"),
    };
    assert_eq!(active.state, BatchState::Active);
    assert_eq!(active.attempt, 2);

    // 反序补齐确认不依赖预置次序。
    let (partial, current, _) = record_receipt_on_rig(&rig,
        fresh_receipt(receipt_record("d2", "b-r", &digest, 2, true, false, "v2")));
    assert_eq!(partial, BatchVerdict::Freeze("missing: d1".into()));
    assert_eq!(current.state, BatchState::Active);
    // attempt=2 双 healthy → Expand → Completed
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, fresh_receipt(receipt_record("d1", "b-r", &digest, 2, true, false, "v2")));
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Completed);
    assert_eq!(batch.attempt, 2);
}

// —— 5. 漂移核对暂停批次 ——

#[test]
fn drift_check_pauses_batch() {
    let rig = Rig::new("t5-drift");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "plan-drift", "env1", "rp1", &["d1"]);
    let _batch = create_active_batch(&rig, "b-drift", &plan, &["d1"], 1);

    // 无漂移 → 空 drift 且批次不变
    let (drift, batch) = match call(
        &rig.root,
        Request::RolloutDriftCheck {
            plan_id: "plan-drift".into(),
            batch_id: "b-drift".into(),
            actual: target_state("env1"),
        },
    ) {
        Response::RolloutDrift { drift, batch } => (drift, batch),
        other => panic!("{other:?}"),
    };
    assert!(drift.is_empty(), "无漂移应返回空清单");
    assert_eq!(batch.state, BatchState::Active);
    assert_eq!(batch.reason, None);

    // 改数据库维度 → 暂停并记录维度名
    let mut drifted = target_state("env1");
    drifted.database = "drifted-db".into();
    let (drift, batch) = match call(
        &rig.root,
        Request::RolloutDriftCheck {
            plan_id: "plan-drift".into(),
            batch_id: "b-drift".into(),
            actual: drifted,
        },
    ) {
        Response::RolloutDrift { drift, batch } => (drift, batch),
        other => panic!("{other:?}"),
    };
    assert_eq!(drift.len(), 1);
    assert_eq!(drift[0].dimension, "database");
    assert_eq!(drift[0].expected, "d1");
    assert_eq!(drift[0].actual, "drifted-db");
    assert_eq!(batch.state, BatchState::Paused);
    let reason = batch.reason.clone().unwrap_or_default();
    assert!(reason.contains("drift") && reason.contains("database"), "漂移暂停原因: {reason}");

    // actual.env_id 不符 → Err 且批次不变
    let mut wrong_env = target_state("env1");
    wrong_env.env_id = "other-env".into();
    let err = expect_err(call(
        &rig.root,
        Request::RolloutDriftCheck {
            plan_id: "plan-drift".into(),
            batch_id: "b-drift".into(),
            actual: wrong_env,
        },
    ));
    assert!(err.contains("env"), "环境不符应拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-drift".into() }) {
        Response::RolloutBatches(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].state, BatchState::Paused);
            assert_eq!(list[0].reason.as_deref(), Some(reason.as_str()));
        }
        other => panic!("{other:?}"),
    }
}

// —— 6. 授权回退 ——

#[test]
fn rollback_marks_plan_and_batch() {
    let rig = Rig::new("t6-rollback");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "plan-rb", "env1", "rp1", &["d1"]);
    let digest = plan.plan_digest.clone();
    let _batch = create_active_batch(&rig, "b-rb", &plan, &["d1"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-rb", &digest, 1, true, false, "v2"));
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Completed);

    // Ops 授权回退 → 计划与批次均 RolledBack
    let outcome = match call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-rb".into(), batch_id: "b-rb".into() },
    ) {
        Response::RolloutRollback(outcome) => outcome,
        other => panic!("授权回退失败: {other:?}"),
    };
    assert_eq!(outcome.plan.state, PlanState::RolledBack);
    assert_eq!(outcome.batch.state, BatchState::RolledBack);
    assert!(
        outcome.batch.reason.as_deref().unwrap_or("").contains("rollback: ops"),
        "回退原因应记录授权者: {:?}",
        outcome.batch.reason
    );

    // 重复同请求幂等（core 已 RolledBack 幂等忽略）
    let again = match call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-rb".into(), batch_id: "b-rb".into() },
    ) {
        Response::RolloutRollback(outcome) => outcome,
        other => panic!("重复回退应幂等: {other:?}"),
    };
    assert_eq!(again.plan.state, PlanState::RolledBack);
    assert_eq!(again.batch.state, BatchState::RolledBack);
    assert_eq!(again.batch.reason, outcome.batch.reason);

    // 回退点被覆盖为未验证后：rollback 拒绝且不改状态（回退点校验先于幂等）
    let cleared = match call(
        &rig.ops,
        Request::RolloutRollbackPointSet { point: rp_record("rp1", "env1", false) },
    ) {
        Response::RolloutRollbackPoint(point) => point,
        other => panic!("{other:?}"),
    };
    assert!(!cleared.verified);
    let err = expect_err(call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-rb".into(), batch_id: "b-rb".into() },
    ));
    assert!(err.contains("rollback-point"), "未验证回退点必须拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-rb".into() }) {
        Response::RolloutBatches(list) => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].state, BatchState::RolledBack);
            assert_eq!(list[0].reason, outcome.batch.reason);
        }
        other => panic!("{other:?}"),
    }
}

// —— 7. 重启恢复 ——

#[test]
fn restart_restores_rollout_state() {
    let rig = Rig::new("t7-restart");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "plan-rs", "env1", "rp1", &["d1", "d2"]);
    let digest = plan.plan_digest.clone();
    let _batch = create_active_batch(&rig, "b-rs", &plan, &["d1", "d2"], 1);
    let (verdict, batch, _) =
        record_receipt_on_rig(&rig, receipt_record("d1", "b-rs", &digest, 1, true, false, "v2"));
    let batch = freeze_partial(&rig.root, batch, &verdict);
    assert_eq!(batch.state, BatchState::Frozen);

    // 以同数据目录重建服务
    let (_svc, sock) = rig.rebuild();

    // 计划视图 / 回退点 / 批次清单恢复
    let view = match call(&sock, Request::RolloutPlanView { plan_id: "plan-rs".into() }) {
        Response::RolloutPlanView(view) => view,
        other => panic!("重启后计划视图丢失: {other:?}"),
    };
    assert_eq!(view.plan.plan_id, "plan-rs");
    assert_eq!(view.plan.plan_digest, digest);
    assert!(
        view.plan.approved_by == "ops" && view.plan.state == PlanState::Executing,
        "计划批准与执行状态应恢复: {:?}",
        view.plan
    );
    assert_eq!(view.environment.as_ref().map(|e| e.env_id.as_str()), Some("env1"));
    assert!(view.rollback_point.as_ref().is_some_and(|p| p.verified));
    let batches = match call(&sock, Request::RolloutBatchList { plan_id: "plan-rs".into() }) {
        Response::RolloutBatches(list) => list,
        other => panic!("重启后批次清单丢失: {other:?}"),
    };
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].batch_id, "b-rs");
    assert_eq!(batches[0].state, BatchState::Frozen);
    assert_eq!(batches[0].attempt, 1);

    // 重启后补 attempt=1 的第二条 healthy：按恢复的回执裁定 Expand（Frozen 不迁移）
    let (verdict, batch, _) = record_receipt_on(
        &sock,
        receipt_record("d2", "b-rs", &digest, 1, true, false, "v2"),
    );
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Frozen);

    // Frozen→Active 后 attempt=2；补 attempt=2 单条回执应判 missing（旧尝试号回执不误计）
    let active = match call(
        &sock,
        Request::RolloutBatchState {
            batch_id: "b-rs".into(),
            state: BatchState::Active,
            reason: None,
        },
    ) {
        Response::RolloutBatch(batch) => batch,
        other => panic!("{other:?}"),
    };
    assert_eq!(active.attempt, 2);
    let (verdict, batch, _) = record_receipt_on(
        &sock,
        fresh_receipt(receipt_record("d1", "b-rs", &digest, 2, true, false, "v2")),
    );
    match &verdict {
        BatchVerdict::Freeze(reason) => {
            assert!(
                reason.contains("missing") && reason.contains("d2"),
                "attempt=2 应只计 attempt=2 回执: {reason}"
            );
        }
        other => panic!("{other:?}"),
    }
    let batch = freeze_partial(&sock, batch, &verdict);
    assert_eq!(batch.state, BatchState::Frozen);
    assert_eq!(batch.attempt, 2);
}

// —— 8. 角色门禁与可见域 ——

#[test]
fn role_gates_and_visibility() {
    let rig = Rig::with_memberships("t8-roles");
    seed_org_spaces(&rig.root);

    // Admin 在 alpha/proj-a 设置环境（Admin 不受成员关系主体约束）
    match call(
        &rig.root,
        Request::RolloutEnvironmentSet { environment: env_record("env-a", "proj-a") },
    ) {
        Response::RolloutEnvironment(_) => {}
        other => panic!("环境设置失败: {other:?}"),
    }
    // 真实创建同空间回退点以及空间 B 的环境/回退点（计划引用须存在且同归属）
    match call(
        &rig.root,
        Request::RolloutRollbackPointSet { point: rp_record("rp-a", "env-a", true) },
    ) {
        Response::RolloutRollbackPoint(_) => {}
        other => panic!("回退点设置失败: {other:?}"),
    }
    let mut env_b = env_record("env-b", "proj-b");
    env_b.organization = "beta".into();
    match call(&rig.root, Request::RolloutEnvironmentSet { environment: env_b }) {
        Response::RolloutEnvironment(_) => {}
        other => panic!("空间 B 环境设置失败: {other:?}"),
    }
    match call(
        &rig.root,
        Request::RolloutRollbackPointSet { point: rp_record("rp-b", "env-b", true) },
    ) {
        Response::RolloutRollbackPoint(_) => {}
        other => panic!("空间 B 回退点设置失败: {other:?}"),
    }

    // EndUser / Developer 调 env set（SpaceManage 仅 Admin）→ EPERM
    let env_denied = env_record("env-a2", "proj-a");
    assert!(expect_eperm(call(
        &rig.dev,
        Request::RolloutEnvironmentSet { environment: env_denied.clone() },
    ))
    .contains("规制拦截"));
    assert!(expect_eperm(call(
        &rig.user,
        Request::RolloutEnvironmentSet { environment: env_denied },
    ))
    .contains("规制拦截"));

    // Developer 可 plan submit（WorkflowCreate，且成员可见 proj-a）
    let mut plan_arg = plan_record_in("plan-dev", "proj-a", "env-a", "rp-a", &["d1"]);
    let dev_plan = match call(&rig.dev, Request::RolloutPlanSubmit { plan: plan_arg.clone() }) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("Developer 应可提交发布计划: {other:?}"),
    };
    assert_eq!(dev_plan.submitted_by, "dev");
    assert_eq!(dev_plan.state, PlanState::Draft);

    // OpsEngineer plan submit → EPERM（无 WorkflowCreate）
    plan_arg.plan_id = "plan-ops".into();
    assert!(expect_eperm(call(
        &rig.ops,
        Request::RolloutPlanSubmit { plan: plan_arg },
    ))
    .contains("规制拦截"));

    // 其他计划：alpha/proj-a 一份（Admin 提交），beta/proj-b 一份
    assert!(matches!(
        call(
            &rig.root,
            Request::RolloutPlanSubmit {
                plan: plan_record_in("plan-a1", "proj-a", "env-a", "rp-a", &["d1"]),
            },
        ),
        Response::RolloutPlan(_)
    ));
    let mut plan_b = plan_record_in("plan-b1", "proj-b", "env-b", "rp-b", &["d1"]);
    plan_b.organization = "beta".into();
    assert!(matches!(
        call(&rig.root, Request::RolloutPlanSubmit { plan: plan_b }),
        Response::RolloutPlan(_)
    ));

    // EndUser plan view → 允许（MetricsRead），可见空间内
    let view = match call(&rig.user, Request::RolloutPlanView { plan_id: "plan-dev".into() }) {
        Response::RolloutPlanView(view) => view,
        other => panic!("EndUser 计划视图应允许: {other:?}"),
    };
    assert_eq!(view.plan.plan_id, "plan-dev");
    // 跨空间 plan view → 不可见（EPERM）
    let msg = expect_eperm(call(
        &rig.user,
        Request::RolloutPlanView { plan_id: "plan-b1".into() },
    ));
    assert!(msg.contains("可见") || msg.contains("成员拦截"), "{msg}");

    // RolloutPlans 按组织/空间过滤，plan_id 字典序
    let plans = match call(
        &rig.dev,
        Request::RolloutPlans { organization: "alpha".into(), space_id: "proj-a".into() },
    ) {
        Response::RolloutPlans(plans) => plans,
        other => panic!("{other:?}"),
    };
    let ids: Vec<&str> = plans.iter().map(|plan| plan.plan_id.as_str()).collect();
    assert_eq!(ids, vec!["plan-a1", "plan-dev"], "只列 alpha/proj-a 且按 plan_id 字典序");
    // beta/proj-b 对仅有 alpha/proj-a 成员关系的 EndUser 不可见 → EPERM
    expect_eperm(call(
        &rig.user,
        Request::RolloutPlans { organization: "beta".into(), space_id: "proj-b".into() },
    ));

    // approve / rollback 角色门禁：Developer / EndUser → EPERM
    assert!(expect_eperm(call(
        &rig.dev,
        Request::RolloutPlanApprove {
            plan_id: "plan-dev".into(),
            valid_until_ms: now_ms() + 60_000,
        },
    ))
    .contains("规制拦截"));
    assert!(expect_eperm(call(
        &rig.user,
        Request::RolloutPlanApprove {
            plan_id: "plan-dev".into(),
            valid_until_ms: now_ms() + 60_000,
        },
    ))
    .contains("规制拦截"));
    assert!(expect_eperm(call(
        &rig.dev,
        Request::RolloutRollback { plan_id: "plan-dev".into(), batch_id: "b-x".into() },
    ))
    .contains("规制拦截"));
    assert!(expect_eperm(call(
        &rig.user,
        Request::RolloutRollback { plan_id: "plan-dev".into(), batch_id: "b-x".into() },
    ))
    .contains("规制拦截"));

    // Admin 不豁免组织↔空间一致性（alpha 与 proj-b 属于 beta）
    let err = expect_err(call(
        &rig.root,
        Request::RolloutPlans { organization: "alpha".into(), space_id: "proj-b".into() },
    ));
    assert!(err.contains("不一致"), "Admin 也须组织↔空间一致: {err}");
}

// —— 9. 计划提交/视图的跨空间环境与回退点归属校验 ——

#[test]
fn plan_submit_and_view_enforce_env_and_rollback_point_ownership() {
    let rig = Rig::with_memberships("t9-plan-scope");
    seed_org_spaces(&rig.root);

    // 空间 A 追加同组织第二空间 proj-a2；创建两个空间的真实环境/回退点以及空间 B 的对象。
    assert!(matches!(
        call(
            &rig.root,
            Request::SpaceCreate(space("proj-a2", SpaceKind::Project, Some("dept-a"), 1_000_000)),
        ),
        Response::Ok
    ));
    for (env_id, space_id, org) in [
        ("env-a", "proj-a", "alpha"),
        ("env-a2", "proj-a2", "alpha"),
        ("env-b", "proj-b", "beta"),
    ] {
        let mut env = env_record(env_id, space_id);
        env.organization = org.into();
        match call(&rig.root, Request::RolloutEnvironmentSet { environment: env }) {
            Response::RolloutEnvironment(got) => assert_eq!(got.env_id, env_id),
            other => panic!("环境设置失败: {other:?}"),
        }
    }
    for (point_id, env_id) in [("rp-a", "env-a"), ("rp-a2", "env-a2"), ("rp-b", "env-b")] {
        match call(
            &rig.root,
            Request::RolloutRollbackPointSet { point: rp_record(point_id, env_id, true) },
        ) {
            Response::RolloutRollbackPoint(point) => assert!(point.verified),
            other => panic!("回退点设置失败: {other:?}"),
        }
    }

    // (a) 引用不存在环境 → Err 含 rollout-env 且不落盘
    let err = expect_err(call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-noenv", "proj-a", "env-missing", "rp-a", &["d1"]),
        },
    ));
    assert!(err.contains("rollout-env"), "(a) 不存在环境应拒绝: {err}");
    // (b) 同组织不同空间与跨组织环境 → Err 含 rollout-env-space 且不落盘
    let err = expect_err(call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-otherspace", "proj-a", "env-a2", "rp-a", &["d1"]),
        },
    ));
    assert!(err.contains("rollout-env-space"), "(b) 同组织他空间环境应拒绝: {err}");
    let err = expect_err(call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-otherorg", "proj-a", "env-b", "rp-a", &["d1"]),
        },
    ));
    assert!(err.contains("rollout-env-space"), "(b) 跨组织环境应拒绝: {err}");
    // (c) 回退点不存在或 env_id 与计划环境不符 → Err 含 rollback-point 且不落盘
    let err = expect_err(call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-norp", "proj-a", "env-a", "rp-missing", &["d1"]),
        },
    ));
    assert!(err.contains("rollback-point"), "(c) 不存在回退点应拒绝: {err}");
    let err = expect_err(call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-rpmismatch", "proj-a", "env-a", "rp-a2", &["d1"]),
        },
    ));
    assert!(err.contains("rollback-point"), "(c) 回退点环境不符应拒绝: {err}");
    match call(
        &rig.root,
        Request::RolloutPlans { organization: "alpha".into(), space_id: "proj-a".into() },
    ) {
        Response::RolloutPlans(plans) => assert!(
            plans.is_empty(),
            "被拒计划不得落盘: {:?}",
            plans.iter().map(|p| p.plan_id.as_str()).collect::<Vec<_>>()
        ),
        other => panic!("{other:?}"),
    }

    // 同空间合法计划仍成功并可正常回显环境/回退点
    let valid = match call(
        &rig.dev,
        Request::RolloutPlanSubmit {
            plan: plan_record_in("plan-ok", "proj-a", "env-a", "rp-a", &["d1"]),
        },
    ) {
        Response::RolloutPlan(plan) => plan,
        other => panic!("合法计划提交失败: {other:?}"),
    };
    let view = match call(&rig.user, Request::RolloutPlanView { plan_id: valid.plan_id.clone() }) {
        Response::RolloutPlanView(view) => view,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.environment.as_ref().map(|e| e.env_id.as_str()), Some("env-a"));
    assert_eq!(view.rollback_point.as_ref().map(|p| p.point_id.as_str()), Some("rp-a"));

    // (d) 旧快照/WAL 遗留的跨空间引用计划：视图对外空间环境/回退点过滤为 None，
    //     JSON 不回显外空间任何字段；同空间合法计划仍正常回显。
    let legacy = plan_record_in("plan-leak", "proj-a", "env-b", "rp-b", &["d1"]);
    let mixed = plan_record_in("plan-leak-rp", "proj-a", "env-a", "rp-b", &["d1"]);
    {
        let mut svc = rig.svc.lock().unwrap();
        svc.rollouts.plans.insert(legacy.plan_id.clone(), legacy);
        svc.rollouts.plans.insert(mixed.plan_id.clone(), mixed);
    }
    let resp = call(&rig.user, Request::RolloutPlanView { plan_id: "plan-leak".into() });
    let json = serde_json::to_string(&resp).unwrap();
    let leak_view = match resp {
        Response::RolloutPlanView(view) => view,
        other => panic!("{other:?}"),
    };
    assert!(leak_view.environment.is_none(), "外空间环境必须过滤为 None");
    assert!(leak_view.rollback_point.is_none(), "外空间回退点必须过滤为 None");
    for forbidden in ["\"beta\"", "proj-b", "环境 env-b", "art-v1", "verified_by", "\"stage\""] {
        assert!(!json.contains(forbidden), "视图 JSON 不得回显外空间字段 {forbidden}: {json}");
    }
    // 环境同空间、回退点跨空间：环境可见，回退点仍过滤且不泄露外空间字段
    let resp = call(&rig.user, Request::RolloutPlanView { plan_id: "plan-leak-rp".into() });
    let json = serde_json::to_string(&resp).unwrap();
    let mixed_view = match resp {
        Response::RolloutPlanView(view) => view,
        other => panic!("{other:?}"),
    };
    assert_eq!(mixed_view.environment.as_ref().map(|e| e.env_id.as_str()), Some("env-a"));
    assert!(mixed_view.rollback_point.is_none(), "回退点 env_id 不符必须过滤为 None");
    for forbidden in ["\"beta\"", "proj-b", "art-v1", "verified_by"] {
        assert!(!json.contains(forbidden), "混合视图不得回显外空间回退点 {forbidden}: {json}");
    }
    // 过滤后同空间合法计划仍正常回显
    let view = match call(&rig.user, Request::RolloutPlanView { plan_id: "plan-ok".into() }) {
        Response::RolloutPlanView(view) => view,
        other => panic!("{other:?}"),
    };
    assert_eq!(view.environment.as_ref().map(|e| e.env_id.as_str()), Some("env-a"));
    assert_eq!(view.rollback_point.as_ref().map(|p| p.point_id.as_str()), Some("rp-a"));
}

// —— 10. 执行路径对发布环境归属的重校验 ——

#[test]
fn execution_rechecks_env_ownership_after_relocation() {
    let rig = Rig::new("t10-env-relocate");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    assert!(matches!(
        call(
            &rig.root,
            Request::SpaceCreate(space("proj2", SpaceKind::Project, Some("dept"), 1_000_000)),
        ),
        Response::Ok
    ));

    let plan = submit_and_approve_plan(&rig, "plan-reloc", "env1", "rp1", &["d1", "d2"]);
    let _batch = create_active_batch(&rig, "b-reloc", &plan, &["d1"], 1);

    // (e) 计划批准后把同 env_id 换到另一空间 → batch_create 与 rollback 均拒绝且不落盘
    match call(
        &rig.root,
        Request::RolloutEnvironmentSet { environment: env_record("env1", "proj2") },
    ) {
        Response::RolloutEnvironment(env) => assert_eq!(env.space_id, "proj2"),
        other => panic!("环境改归属失败: {other:?}"),
    }
    let err = expect_err(call(
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record("b-reloc2", "plan-reloc", "env1", &["d1"], 1),
        },
    ));
    assert!(err.contains("rollout-env-space"), "改归属后批次创建应拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-reloc".into() }) {
        Response::RolloutBatches(list) => {
            assert_eq!(list.len(), 1, "拒绝的批次不得落盘");
            assert_eq!(list[0].batch_id, "b-reloc");
            assert_eq!(list[0].state, BatchState::Active);
        }
        other => panic!("{other:?}"),
    }
    let err = expect_err(call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-reloc".into(), batch_id: "b-reloc".into() },
    ));
    assert!(err.contains("rollout-env-space"), "改归属后回退应拒绝: {err}");
    match call(&rig.root, Request::RolloutPlanView { plan_id: "plan-reloc".into() }) {
        Response::RolloutPlanView(view) => {
            assert_eq!(view.plan.state, PlanState::Executing, "拒绝的回退不得改计划状态");
            assert!(view.environment.is_none(), "改归属后的环境不属计划空间，视图不显示");
        }
        other => panic!("{other:?}"),
    }
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-reloc".into() }) {
        Response::RolloutBatches(list) => {
            assert_eq!(list[0].state, BatchState::Active, "拒绝的回退不得改批次状态");
        }
        other => panic!("{other:?}"),
    }

    // 环境不存在 → batch_create / rollback 均拒绝且文案含 rollout-env
    rig.svc.lock().unwrap().rollouts.environments.remove("env1");
    let err = expect_err(call(
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record("b-reloc-missing", "plan-reloc", "env1", &["d1"], 1),
        },
    ));
    assert!(err.contains("rollout-env"), "环境缺失后批次创建应拒绝: {err}");
    let err = expect_err(call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-reloc".into(), batch_id: "b-reloc".into() },
    ));
    assert!(err.contains("rollout-env"), "环境缺失后回退应拒绝: {err}");
    match call(&rig.root, Request::RolloutBatchList { plan_id: "plan-reloc".into() }) {
        Response::RolloutBatches(list) => {
            assert_eq!(list.len(), 1, "环境缺失拒绝的批次不得落盘");
            assert_eq!(list[0].state, BatchState::Active);
        }
        other => panic!("{other:?}"),
    }

    // 换回归属后可执行（证明是归属校验而非误伤）：新建批次成功，随后回退成功
    match call(
        &rig.root,
        Request::RolloutEnvironmentSet { environment: env_record("env1", "proj") },
    ) {
        Response::RolloutEnvironment(env) => assert_eq!(env.space_id, "proj"),
        other => panic!("环境恢复归属失败: {other:?}"),
    }
    denied_unchanged(&rig, &rig.root, Request::RolloutBatchCreate {
        batch: batch_record("b-reloc3", "plan-reloc", "env1", &["d1"], 1),
    });
    let (verdict, _, _) = record_receipt_on_rig(&rig,
        receipt_record("d1", "b-reloc", &plan.plan_digest, 1, true, false, "v2"));
    assert_eq!(verdict, BatchVerdict::Expand);
    match call(
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record("b-reloc3", "plan-reloc", "env1", &["d2"], 1),
        },
    ) {
        Response::RolloutBatch(batch) => assert_eq!(batch.state, BatchState::Active),
        other => panic!("恢复归属后批次创建应成功: {other:?}"),
    }
    match call(
        &rig.ops,
        Request::RolloutRollback { plan_id: "plan-reloc".into(), batch_id: "b-reloc3".into() },
    ) {
        Response::RolloutRollback(outcome) => {
            assert_eq!(outcome.plan.state, PlanState::RolledBack);
            assert_eq!(outcome.batch.state, BatchState::RolledBack);
        }
        other => panic!("恢复归属后回退应成功: {other:?}"),
    }
}


fn rollout_fixture(tag: &str) -> (Rig, PlanRecord) {
    let rig = Rig::new(tag);
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "p", "env1", "rp1", &["d1", "d2"]);
    create_active_batch(&rig, "b", &plan, &["d1"], 1);
    (rig, plan)
}

fn denied_unchanged(rig: &Rig, sock: &Path, req: Request) -> String {
    let before = rig.svc.lock().unwrap().rollouts.clone();
    let msg = expect_err(call(sock, req));
    let svc = rig.svc.lock().unwrap();
    assert_eq!(svc.rollouts, before);
    assert!(svc
        .audits
        .last()
        .is_some_and(|a| !a.allowed && a.target.starts_with("rollout-")));
    msg
}

fn create_request(id: &str, device: &str, attempt: u32) -> Request {
    Request::RolloutBatchCreate {
        batch: batch_record(id, "p", "env1", &[device], attempt),
    }
}

fn state_request(state: BatchState) -> Request {
    Request::RolloutBatchState {
        batch_id: "b".into(),
        state,
        reason: None,
    }
}

#[test]
fn rollout_requires_bound_receipts_before_expansion() {
    let (rig, plan) = rollout_fixture("proof");
    let good = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
    let mut wrong = good.clone();
    wrong.artifact_digest = "art-other".into();
    let (verdict, batch, _) = record_receipt_on_rig(&rig, wrong);
    assert!(matches!(verdict, BatchVerdict::Freeze(_)));
    assert_eq!(batch.state, BatchState::Frozen);
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    let mut wrong_device = good.clone();
    wrong_device.device_id = "d2".into();
    let mut wrong_digest = good;
    wrong_digest.plan_digest = "other".into();
    for receipt in [wrong_device, wrong_digest] {
        denied_unchanged(&rig, &rig.root, Request::RolloutReceiptRecord { receipt });
    }
}

#[test]
fn rollout_no_parallel_or_implicit_retry() {
    let (rig, plan) = rollout_fixture("serial");
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    let (_, frozen, _) = record_receipt_on_rig(
        &rig,
        receipt_record("d1", "b", &plan.plan_digest, 1, false, true, "v2"),
    );
    assert_eq!(frozen.state, BatchState::Frozen);
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    assert!(matches!(call(&rig.root, create_request("b", "d1", 1)),
        Response::RolloutBatch(b) if b == frozen));
    let (svc, sock) = rig.rebuild();
    expect_err(call(&sock, create_request("next", "d2", 1)));
    assert_eq!(
        svc.lock().unwrap().rollouts,
        rig.svc.lock().unwrap().rollouts
    );
}

#[test]
fn rollout_creation_keys_are_immutable() {
    let (rig, _) = rollout_fixture("keys");
    denied_unchanged(&rig, &rig.root, create_request("b", "d2", 1));
    denied_unchanged(&rig, &rig.root, create_request("b", "d1", 2));
    for field in ["env", "group"] {
        let mut batch = batch_record("b", "p", "env1", &["d1"], 1);
        if field == "env" {
            batch.env_id = "other".into();
        } else {
            batch.device_group = "other".into();
        }
        denied_unchanged(&rig, &rig.root, Request::RolloutBatchCreate { batch });
    }
    let mut plan = plan_record("p", "env1", "rp1", &["d1", "d2"]);
    plan.artifact_digest = "other".into();
    denied_unchanged(&rig, &rig.arch, Request::RolloutPlanSubmit { plan });
    submit_and_approve_plan(&rig, "first", "env1", "rp1", &["d1"]);
    denied_unchanged(
        &rig,
        &rig.root,
        Request::RolloutBatchCreate {
            batch: batch_record("first", "first", "env1", &["d1"], 2),
        },
    );
}

#[test]
fn rollout_manual_terminal_states_are_denied_and_audited() {
    let (rig, _) = rollout_fixture("manual");
    denied_unchanged(&rig, &rig.ops, state_request(BatchState::Completed));
    assert!(matches!(
        call(&rig.root, state_request(BatchState::Paused)),
        Response::RolloutBatch(_)
    ));
    denied_unchanged(&rig, &rig.ops, state_request(BatchState::RolledBack));
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    assert!(matches!(call(&rig.root, create_request("b", "d1", 1)),
        Response::RolloutBatch(b) if b.state == BatchState::Paused && b.attempt == 1));
    let (svc, _) = rig.rebuild();
    assert_eq!(
        svc.lock().unwrap().rollouts,
        rig.svc.lock().unwrap().rollouts
    );
}

#[test]
fn rollout_activation_rechecks_execution_gate() {
    let (rig, _) = rollout_fixture("resume");
    for state in [BatchState::Paused, BatchState::Frozen] {
        assert!(matches!(
            call(&rig.root, state_request(state)),
            Response::RolloutBatch(_)
        ));
        let activate = || state_request(BatchState::Active);
        assert!(denied_unchanged(&rig, &rig.ops, activate()).contains("separation"));
        let original = rig.svc.lock().unwrap().rollouts.clone();
        for field in ["expiry", "point", "env", "digest"] {
            {
                let mut svc = rig.svc.lock().unwrap();
                let store = &mut svc.rollouts;
                match field {
                    "expiry" => store.plans.get_mut("p").unwrap().approval_valid_until_ms = 1,
                    "point" => store.rollback_points.get_mut("rp1").unwrap().verified = false,
                    "env" => store.environments.get_mut("env1").unwrap().space_id = "moved".into(),
                    _ => store.plans.get_mut("p").unwrap().version_label = "changed".into(),
                }
            }
            denied_unchanged(&rig, &rig.root, activate());
            rig.svc.lock().unwrap().rollouts = original.clone();
        }
        let attempt = if state == BatchState::Paused { 1 } else { 2 };
        assert!(
            matches!(call(&rig.root, activate()), Response::RolloutBatch(b) if b.attempt == attempt)
        );
        assert!(
            matches!(call(&rig.root, activate()), Response::RolloutBatch(b) if b.attempt == attempt)
        );
    }
    let (svc, _) = rig.rebuild();
    assert_eq!(
        svc.lock().unwrap().rollouts,
        rig.svc.lock().unwrap().rollouts
    );
}

#[test]
fn rollout_only_covered_plan_completes_and_rollback_stops_all_batches() {
    let (rig, plan) = rollout_fixture("covered");
    for (id, device, expected) in [
        ("b", "d1", PlanState::Executing),
        ("next", "d2", PlanState::Completed),
    ] {
        if id == "next" {
            denied_unchanged(&rig, &rig.root, create_request("overlap", "d1", 1));
            create_active_batch(&rig, id, &plan, &[device], 1);
        }
        let good = receipt_record(device, id, &plan.plan_digest, 1, true, false, "v2");
        for _ in 0..2 {
            let (verdict, batch, _) = record_receipt_on_rig(&rig, good.clone());
            assert_eq!(verdict, BatchVerdict::Expand);
            assert_eq!(batch.state, BatchState::Completed);
            assert_eq!(rig.svc.lock().unwrap().rollouts.plans["p"].state, expected);
            assert!(
                matches!(call(&rig.root, create_request(id, device, 1)), Response::RolloutBatch(b) if b == batch)
            );
        }
    }
    denied_unchanged(&rig, &rig.ops, state_request(BatchState::RolledBack));
    assert!(matches!(
        call(
            &rig.ops,
            Request::RolloutRollback {
                plan_id: "p".into(),
                batch_id: "next".into()
            }
        ),
        Response::RolloutRollback(_)
    ));
    let (svc, _) = rig.rebuild();
    let restored = svc.lock().unwrap().rollouts.clone();
    assert_eq!(restored, rig.svc.lock().unwrap().rollouts);
    assert_eq!(restored.plans["p"].state, PlanState::RolledBack);
    assert!(restored
        .batches
        .values()
        .all(|b| b.state == BatchState::RolledBack));
}

#[test]
fn rollout_legacy_snapshot_without_proof_cannot_expand() {
    let (rig, _) = rollout_fixture("legacy");
    let mut snapshot = rig.svc.lock().unwrap().snapshot();
    snapshot.rollouts.batches.get_mut("b").unwrap().state = BatchState::Completed;
    let dir = tmp_dir("old-state");
    std::fs::write(
        dir.join("factory.state.json"),
        serde_json::to_vec(&snapshot).unwrap(),
    )
    .unwrap();
    let service = Arc::new(Mutex::new(build_svc(&dir, None)));
    let sock = dir.join("legacy.sock");
    serve(&sock, service.clone(), UdsCaller::root(None));
    expect_err(call(&sock, create_request("next", "d2", 1)));
    let svc = service.lock().unwrap();
    assert_eq!(svc.rollouts.batches["b"].state, BatchState::Frozen);
    assert_eq!(svc.rollouts.batches.len(), 1);
}

#[test]
fn rollout_legacy_partial_rollback_requires_authorized_repair() {
    let (rig, _) = rollout_fixture("repair");
    rig.svc
        .lock()
        .unwrap()
        .rollouts
        .batches
        .get_mut("b")
        .unwrap()
        .state = BatchState::RolledBack;
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    let req = || Request::RolloutRollback {
        plan_id: "p".into(),
        batch_id: "b".into(),
    };
    expect_eperm(call(&rig.dev, req()));
    assert_eq!(
        rig.svc.lock().unwrap().rollouts.plans["p"].state,
        PlanState::Executing
    );
    assert!(matches!(call(&rig.ops, req()), Response::RolloutRollback(r)
        if r.plan.state == PlanState::RolledBack && r.batch.state == BatchState::RolledBack));
    let (svc, _) = rig.rebuild();
    assert_eq!(
        svc.lock().unwrap().rollouts,
        rig.svc.lock().unwrap().rollouts
    );
}

#[test]
fn rollout_failed_retry_cannot_be_replaced_by_replayed_creation() {
    let (rig, plan) = rollout_fixture("replay");
    let first = receipt_record("d1", "b", &plan.plan_digest, 1, false, true, "v2");
    record_receipt_on_rig(&rig, first);
    assert!(matches!(call(&rig.root, state_request(BatchState::Active)),
        Response::RolloutBatch(b) if b.attempt == 2));
    let (_, second, _) = record_receipt_on_rig(
        &rig,
        receipt_record("d1", "b", &plan.plan_digest, 2, false, false, "v2"),
    );
    assert_eq!(second.state, BatchState::Frozen);
    assert!(matches!(call(&rig.root, create_request("b", "d1", 1)),
        Response::RolloutBatch(b) if b == second));
    denied_unchanged(&rig, &rig.root, create_request("b", "d1", 2));
    let (svc, sock) = rig.rebuild();
    assert_eq!(svc.lock().unwrap().rollouts.batches["b"], second);
    assert!(matches!(call(&sock, state_request(BatchState::Active)),
        Response::RolloutBatch(b) if b.attempt == 3));
    let (verdict, batch, _) = record_receipt_on(
        &sock,
        fresh_receipt(receipt_record("d1", "b", &plan.plan_digest, 3, true, false, "v2")),
    );
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Completed);
    assert!(matches!(call(&sock, create_request("next", "d2", 1)),
        Response::RolloutBatch(b) if b.state == BatchState::Active));
}

#[test]
fn rollout_replaying_wrong_artifact_after_success_is_not_expand() {
    let (rig, plan) = rollout_fixture("stale");
    let mut bad = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
    bad.artifact_digest = "art-other".into();
    let (verdict, _, _) = record_receipt_on_rig(&rig, bad.clone());
    assert!(matches!(verdict, BatchVerdict::Freeze(_)));
    assert!(matches!(call(&rig.root, state_request(BatchState::Active)),
        Response::RolloutBatch(b) if b.attempt == 2));
    let good = fresh_receipt(receipt_record("d1", "b", &plan.plan_digest, 2, true, false, "v2"));
    let (verdict, _, _) = record_receipt_on_rig(&rig, good);
    assert_eq!(verdict, BatchVerdict::Expand);
    denied_unchanged(
        &rig,
        &rig.root,
        Request::RolloutReceiptRecord { receipt: bad },
    );
}


#[test]
fn rollout_reauthorization_requires_each_device_after_activation() {
    let rig = Rig::new("fresh");
    seed_spaces(&rig.root);
    seed_env_rp(&rig, "env1", "rp1");
    let plan = submit_and_approve_plan(&rig, "p", "env1", "rp1", &["d1", "d2", "d3"]);
    create_active_batch(&rig, "b", &plan, &["d1", "d2"], 1);
    let report = |device| receipt_record(device, "b", &plan.plan_digest, 2, true, false, "v2");
    record_receipt_on_rig(
        &rig,
        receipt_record("d1", "b", &plan.plan_digest, 1, false, true, "v2"),
    );
    for d in ["d1", "d2"] {
        assert_eq!(
            record_receipt_on_rig(&rig, report(d)).1.state,
            BatchState::Frozen
        );
    }
    assert!(
        matches!(call(&rig.root, state_request(BatchState::Active)), Response::RolloutBatch(b) if b.attempt == 2)
    );
    let (svc, sock) = rig.rebuild();
    let before = svc.lock().unwrap().rollouts.clone();
    for device in ["d1", "d2"] {
        expect_err(call(
            &sock,
            Request::RolloutReceiptRecord {
                receipt: report(device),
            },
        ));
    }
    assert_eq!(svc.lock().unwrap().rollouts, before);
    assert_eq!(before.pending_receipts.len(), 2);
    let fresh = |device| RolloutReceipt {
        at_ms: now_ms(),
        ..report(device)
    };
    let d1 = fresh("d1");
    let (verdict, batch, _) = record_receipt_on(&sock, d1.clone());
    assert_eq!(record_receipt_on(&sock, d1).1, batch);
    assert_eq!(verdict, BatchVerdict::Freeze("missing: d2".into()));
    assert_eq!(batch.state, BatchState::Active);
    assert_eq!(batch.attempt, 2);
    expect_err(call(&sock, create_request("next", "d3", 1)));
    assert_eq!(svc.lock().unwrap().rollouts.batches.len(), 1);
    let (verdict, batch, _) = record_receipt_on(&sock, fresh("d2"));
    assert_eq!(verdict, BatchVerdict::Expand);
    assert_eq!(batch.state, BatchState::Completed);
    assert_eq!(batch.attempt, 2);
    assert!(matches!(
        call(&sock, create_request("next", "d3", 1)),
        Response::RolloutBatch(_)
    ));
}

#[test]
fn rollout_late_counterevidence_blocks_expansion_after_restart() {
    let (rig, plan) = rollout_fixture("late");
    let good = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
    assert_eq!(
        record_receipt_on_rig(&rig, good.clone()).1.state,
        BatchState::Completed
    );
    let bad = RolloutReceipt {
        healthy: false,
        ..good
    };
    let (verdict, batch, _) = record_receipt_on_rig(&rig, bad.clone());
    assert!(matches!(verdict, BatchVerdict::Pause(_)));
    assert_eq!(batch.state, BatchState::Paused);
    denied_unchanged(&rig, &rig.root, create_request("next", "d2", 1));
    let (svc, sock) = rig.rebuild();
    expect_err(call(&sock, create_request("next", "d2", 1)));
    assert_eq!(
        svc.lock().unwrap().rollouts,
        rig.svc.lock().unwrap().rollouts
    );
    assert!(svc.lock().unwrap().rollouts.receipts.contains(&bad));
}

#[test]
fn rollout_approved_rollback_point_cannot_be_retargeted() {
    let (rig, _) = rollout_fixture("pin");
    seed_env_rp(&rig, "env2", "rp2");
    for field in ["env", "version", "artifact"] {
        let mut point = rp_record("rp1", "env1", true);
        match field {
            "env" => point.env_id = "env2".into(),
            "version" => point.version_label = "other".into(),
            _ => point.artifact_digest = "other".into(),
        }
        denied_unchanged(&rig, &rig.ops, Request::RolloutRollbackPointSet { point });
    }
    for verified in [false, true] {
        let point = rp_record("rp1", "env1", verified);
        assert!(
            matches!(call(&rig.ops, Request::RolloutRollbackPointSet { point }),
            Response::RolloutRollbackPoint(p) if p.verified == verified)
        );
    }
}

#[test]
fn rollout_approver_cannot_supply_own_positive_evidence() {
    let (rig, plan) = rollout_fixture("own-proof");
    let report = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
    let error = denied_unchanged(
        &rig,
        &rig.ops,
        Request::RolloutReceiptRecord {
            receipt: report.clone(),
        },
    );
    assert!(error.contains("separation"));
    // 不阻碍负面告警上报。
    let bad = RolloutReceipt {
        healthy: false,
        ..report
    };
    let (_, batch, _) = record_receipt_on(&rig.ops, bad);
    assert_eq!(batch.state, BatchState::Frozen);
}

#[test]
fn rollout_late_counterevidence_keeps_inflight_observations() {
    for offline in [true, false] {
        let (rig, plan) = rollout_fixture("inflight");
        let good = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
        record_receipt_on_rig(&rig, good.clone());
        create_active_batch(&rig, "next", &plan, &["d2"], 1);
        let late = RolloutReceipt {
            healthy: false,
            ..good.clone()
        };
        let (_, paused, _) = record_receipt_on_rig(&rig, late.clone());
        assert_eq!(paused.state, BatchState::Paused);
        let report = receipt_record("d2", "next", &plan.plan_digest, 1, !offline, offline, "v2");
        let (verdict, batch, _) = record_receipt_on_rig(&rig, report.clone());
        assert_ne!(verdict, BatchVerdict::Expand);
        assert!(matches!(
            batch.state,
            BatchState::Paused | BatchState::Frozen
        ));
        let (svc, sock) = rig.rebuild();
        let restored = svc.lock().unwrap().rollouts.clone();
        assert_eq!(restored, rig.svc.lock().unwrap().rollouts);
        assert_eq!(restored.receipts, vec![good, late, report]);
        assert_eq!(restored.plans["p"].state, PlanState::Executing);
        expect_err(call(
            &sock,
            Request::RolloutBatchState {
                batch_id: "next".into(),
                state: BatchState::Active,
                reason: None,
            },
        ));
        assert!(
            matches!(call(&sock, Request::RolloutRollback { plan_id: "p".into(), batch_id: "next".into() }),
            Response::RolloutRollback(out) if out.plan.state == PlanState::RolledBack)
        );
        assert_eq!(svc.lock().unwrap().rollouts.receipts, restored.receipts);
    }
}


fn scoped_delivery(tag: &str) -> (Rig, PlanRecord) {
    let rig = Rig::with_memberships(tag);
    seed_org_spaces(&rig.root);
    assert!(matches!(call(&rig.root, Request::RolloutEnvironmentSet {
        environment: env_record("env1", "proj-a"),
    }), Response::RolloutEnvironment(_)));
    assert!(matches!(call(&rig.root, Request::RolloutRollbackPointSet {
        point: rp_record("rp1", "env1", true),
    }), Response::RolloutRollbackPoint(_)));
    assert!(matches!(call(&rig.dev, Request::RolloutPlanSubmit {
        plan: plan_record_in("p", "proj-a", "env1", "rp1", &["d1", "d2"]),
    }), Response::RolloutPlan(p) if p.submitted_by == "dev"));
    let plan = match call(&rig.root, Request::RolloutPlanApprove {
        plan_id: "p".into(), valid_until_ms: now_ms() + 3_600_000,
    }) {
        Response::RolloutPlan(p) => p,
        other => panic!("审批失败: {other:?}"),
    };
    assert_eq!(plan.approved_by, "root");
    (rig, plan)
}

fn bind_ops(rig: &Rig, org: &str, version: u64) {
    let path = rig.memberships_path.as_ref().unwrap();
    let contents = format!(r#"[[organization]]
id = "{org}"
departments = ["dept-a"]
[[membership]]
organization = "{org}"
space = "proj-a"
principal = "ops"
post = "ops"
not_before = 0
policy_version = {version}
"#);
    std::fs::write(path, contents).unwrap();
}

#[test]
fn rollout_detached_organization_does_not_restore_role_only_creation() {
    let (rig, _) = scoped_delivery("detach");
    expect_eperm(call(&rig.ops, create_request("b", "d1", 1)));
    std::fs::write(rig.memberships_path.as_ref().unwrap(), "membership = []\n").unwrap();
    let before = rig.svc.lock().unwrap().rollouts.clone();
    expect_eperm(call(&rig.ops, create_request("b", "d1", 1)));
    assert_eq!(rig.svc.lock().unwrap().rollouts, before);
    denied_unchanged(&rig, &rig.root, Request::RolloutPlanView { plan_id: "p".into() });
    denied_unchanged(&rig, &rig.root, Request::RolloutRollbackPointSet { point: rp_record("rp1", "env1", false) });
    denied_unchanged(&rig, &rig.root, Request::RolloutEnvironmentSet { environment: env_record("env1", "proj-a") });
    let (svc, sock) = rig.rebuild();
    expect_eperm(call(&sock, Request::RolloutBatchList { plan_id: "p".into() }));
    assert_eq!(svc.lock().unwrap().rollouts, before);
    // 旧快照中持久化的配置标记也不能因启动时没有传入成员路径而丢失。
    let no_path = Arc::new(Mutex::new(build_svc(&rig.dir, None)));
    let ops = rig.dir.join("no-path.sock");
    serve(&ops, no_path.clone(), UdsCaller { uid: 1003, gid: 1003, pid: None });
    expect_eperm(call(&ops, create_request("b", "d1", 1)));
    assert_eq!(no_path.lock().unwrap().rollouts, before);
}

#[test]
fn rollout_detached_or_reassigned_plan_blocks_receipts_and_rollback() {
    let (rig, plan) = scoped_delivery("reassign");
    bind_ops(&rig, "alpha", 2);
    assert!(matches!(call(&rig.ops, create_request("b", "d1", 1)), Response::RolloutBatch(_)));
    let report = || Request::RolloutReceiptRecord {
        receipt: receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2"),
    };
    let rollback = || Request::RolloutRollback { plan_id: "p".into(), batch_id: "b".into() };
    for org in ["", "beta"] {
        if org.is_empty() {
            std::fs::write(rig.memberships_path.as_ref().unwrap(), "membership = []\n").unwrap();
        } else {
            bind_ops(&rig, org, 3);
        }
        for req in [report(), rollback(), state_request(BatchState::Frozen),
            Request::RolloutDriftCheck { plan_id: "p".into(), batch_id: "b".into(), actual: target_state("env1") },
            Request::RolloutPlanView { plan_id: "p".into() },
            Request::RolloutBatchList { plan_id: "p".into() }] {
            denied_unchanged(&rig, &rig.ops, req);
        }
        denied_unchanged(&rig, &rig.root, rollback());
    }
    bind_ops(&rig, "alpha", 4);
    assert!(matches!(call(&rig.ops, report()), Response::RolloutReceipt { verdict: BatchVerdict::Expand, .. }));
    assert!(matches!(call(&rig.ops, rollback()), Response::RolloutRollback(out) if out.plan.state == PlanState::RolledBack));
    let (svc, _) = rig.rebuild();
    assert_eq!(svc.lock().unwrap().rollouts, rig.svc.lock().unwrap().rollouts);
}

#[test]
fn rollout_duplicate_freeze_after_legacy_active_survives_compaction() {
    use factory_core::wal::{FactoryWal, FactoryWalOp};
    let (rig, plan) = rollout_fixture("mixed");
    let mut initial = rig.svc.lock().unwrap().snapshot();
    initial.rollouts.set_batch_state("b", BatchState::Frozen, Some("hold".into())).unwrap();
    let mut results = Vec::new();
    for compact in [false, true] {
        let dir = tmp_dir("mixed-log");
        let path = dir.join("factory.state.json");
        let wal = FactoryWal::new(path.clone(), 100);
        std::fs::write(&path, serde_json::to_vec(&initial).unwrap()).unwrap();
        let legacy = FactoryWalOp::RolloutBatchState { batch_id: "b".into(), state: BatchState::Active, reason: None };
        std::fs::write(wal.wal_path(), format!("{}\n", serde_json::to_string(&legacy).unwrap())).unwrap();
        let svc = Arc::new(Mutex::new(build_svc(&dir, None)));
        let sock = dir.join("mixed.sock");
        serve(&sock, svc.clone(), UdsCaller::root(None));
        let before = svc.lock().unwrap().snapshot();
        assert_eq!(before.rollouts.legacy_attempt_ceiling["b"], 2);
        assert_eq!(before.rollouts.batches["b"], initial.rollouts.batches["b"]);
        assert!(matches!(call(&sock, state_request(BatchState::Frozen)), Response::RolloutBatch(b) if b == before.rollouts.batches["b"]));
        let after = svc.lock().unwrap().snapshot();
        assert_eq!(after.rollouts, before.rollouts);
        if compact { wal.compact(&after).unwrap(); }
        let offline = receipt_record("d1", "b", &plan.plan_digest, 1, false, true, "v2");
        let (_, frozen, _) = record_receipt_on(&sock, offline.clone());
        assert_eq!(frozen.attempt, 1);
        let restored = wal.load().unwrap();
        assert_eq!(restored.rollouts, svc.lock().unwrap().rollouts);
        assert_eq!(restored.rollouts.receipts, vec![offline]);
        let mut live = build_svc(&dir, None);
        live.rollouts.activate_batch("b", "root", now_ms()).unwrap();
        assert_eq!(live.rollouts.batches["b"].attempt, 3);
        results.push(restored.rollouts);
    }
    assert_eq!(results[0], results[1]);
}


#[test]
fn rollout_detached_rollback_is_denied_without_prior_receipt() {
    let (rig, _) = scoped_delivery("detach-rb");
    bind_ops(&rig, "alpha", 2);
    assert!(matches!(call(&rig.ops, create_request("b", "d1", 1)), Response::RolloutBatch(_)));
    std::fs::write(rig.memberships_path.as_ref().unwrap(), "membership = []\n").unwrap();
    denied_unchanged(&rig, &rig.ops, Request::RolloutRollback { plan_id: "p".into(), batch_id: "b".into() });
    let (svc, _) = rig.rebuild();
    assert_eq!(svc.lock().unwrap().rollouts, rig.svc.lock().unwrap().rollouts);
}

#[test]
fn rollout_configured_empty_directory_is_not_a_legacy_installation() {
    let path = tmp_dir("empty-directory").join("memberships.toml");
    std::fs::write(&path, "membership = []\n").unwrap();
    let rig = Rig::build_rig("empty-org", Some(path));
    seed_spaces(&rig.root);
    denied_unchanged(&rig, &rig.root, Request::RolloutEnvironmentSet { environment: env_record("env1", "proj") });
    let legacy = Rig::new("no-directory");
    seed_spaces(&legacy.root);
    seed_env_rp(&legacy, "env1", "rp1");
    let plan = submit_and_approve_plan(&legacy, "p", "env1", "rp1", &["d1"]);
    create_active_batch(&legacy, "b", &plan, &["d1"], 1);
    let (_, sock) = legacy.rebuild();
    let good = receipt_record("d1", "b", &plan.plan_digest, 1, true, false, "v2");
    assert_eq!(record_receipt_on(&sock, good).1.state, BatchState::Completed);
}

#[test]
fn rollout_reassigned_environment_cannot_overwrite_original_organization() {
    let (rig, _) = scoped_delivery("env-owner");
    bind_ops(&rig, "beta", 2);
    let mut environment = env_record("env1", "proj-a");
    environment.organization = "beta".into();
    denied_unchanged(&rig, &rig.root, Request::RolloutEnvironmentSet { environment });
    denied_unchanged(&rig, &rig.ops, Request::RolloutRollbackPointSet { point: rp_record("rp1", "env1", false) });
}
