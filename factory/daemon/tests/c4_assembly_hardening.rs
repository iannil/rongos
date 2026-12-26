//! C4 回归：组装路径不在宿主执行命令；标识符过白名单；晋升门禁不可自封。

use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::governance::ActorRole;
use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
use factory_core::roles::RoleKind;
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factoryd::auth::ActorDirectory;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::path::{Path, PathBuf};

mod common;

/// 派发时不真的拉起 Agent，直接返回 aid=1。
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

const DEV: u32 = 1001;
const ARCH: u32 = 1002;
const OPS: u32 = 1003;

fn new_service(dir: &Path) -> FactoryService<FakeRuntime> {
    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    svc.actors = ActorDirectory::from_entries(vec![
        (DEV, "dev-bob".into(), ActorRole::Developer),
        (ARCH, "arch-alice".into(), ActorRole::Architect),
        (OPS, "ops-olive".into(), ActorRole::OpsEngineer),
    ])
    .unwrap();
    svc
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-c4-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    std::fs::create_dir_all(dir.join("workspaces").join("ws")).unwrap();
    dir
}

fn call(svc: &mut FactoryService<FakeRuntime>, uid: u32, req: FactoryRequest) -> FactoryResponse {
    svc.handle_uds(UdsCaller { uid, gid: uid, pid: None }, req)
}

fn space(id: &str) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: SpaceKind::Department,
        quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn asset(id: &str, version: &str, rel_path: &str, shared_verified: bool) -> AssetRecord {
    AssetRecord {
        id: id.into(),
        kind: AssetKind::Component,
        name: id.into(),
        version: version.into(),
        rel_path: rel_path.into(),
        source_line: "component".into(),
        space_id: String::new(),
        shared_verified,
        tags: vec![],
    }
}

fn plan(space_id: &str) -> AssemblyPlan {
    AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: space_id.into(),
        line: LineKind::Component,
        component_asset_ids: vec!["biz-sensor".into()],
        target: DeployTarget::EdgeArm64,
    }
}

fn err_code(resp: &FactoryResponse) -> Option<u16> {
    match resp {
        FactoryResponse::Err { code, .. } => Some(*code),
        _ => None,
    }
}

#[test]
fn self_verified_registration_cannot_assemble_until_promoted_and_host_runs_nothing() {
    let dir = tmp("gate");
    let marker = dir.join("host-executed.marker");
    let comp = dir.join("shared/components/biz-sensor");
    std::fs::create_dir_all(&comp).unwrap();
    std::fs::write(comp.join("hook.sh"), format!("#!/bin/sh\ntouch \"{}\"\n", marker.display())).unwrap();

    let mut svc = new_service(&dir);
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space("dept-a"))),
        FactoryResponse::Ok
    ));

    // Developer 注册时自称已晋升：存下来必须是未晋升
    match call(
        &mut svc,
        DEV,
        FactoryRequest::AssetRegister(asset("biz-sensor", "1.0.0", "components/biz-sensor", true)),
    ) {
        FactoryResponse::Asset(rec) => assert!(!rec.shared_verified, "注册不得自封已晋升"),
        other => panic!("注册应成功: {other:?}"),
    }

    // 未晋升：落盘组装被拒
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("dept-a") });
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "{resp:?}");
    assert!(
        dir.join("spaces").join("dept-a").join("dist").exists() == false,
        "被拒的组装不得创建 dist 目录"
    );

    // 10.1 夹具：旧资产晋升须先补录质量/许可证/来源，且质量证据引用真实构建与四类通过报告
    // （报告闸门）——只补前置数据，不改下面的晋升与组装断言
    let digest = factory_core::assembler::component_digest(&comp).unwrap();
    let (build_id, reports) = {
        let mut chain = |role: common::Role, req: FactoryRequest| match role {
            common::Role::Author => call(&mut svc, ARCH, req),
            common::Role::Reviewer => call(&mut svc, 0, req),
        };
        common::seed_build_chain(&mut chain, "dept-a", &digest, "fx")
    };
    let supplement = common::legacy_supplement_request(
        "dept-a",
        "biz-sensor",
        &digest,
        &build_id,
        &reports,
    );
    match call(&mut svc, ARCH, supplement) {
        FactoryResponse::MarketLegacySupplement(_) => {}
        other => panic!("旧资产补录应成功: {other:?}"),
    }

    // 只有 Architect 能晋升
    let resp = call(&mut svc, DEV, FactoryRequest::AssetPromote { id: "biz-sensor".into() });
    assert_eq!(err_code(&resp), Some(abi::EPERM), "{resp:?}");
    assert!(matches!(
        call(&mut svc, ARCH, FactoryRequest::AssetPromote { id: "biz-sensor".into() }),
        FactoryResponse::Asset(_)
    ));

    match call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("dept-a") }) {
        FactoryResponse::Assembled(res) => {
            let out = PathBuf::from(&res.output_dir);
            assert_eq!(res.manifest.components.len(), 1);
            assert_eq!(res.manifest.components[0].id, "biz-sensor");
            assert_eq!(res.manifest.components[0].files, 1);
            let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
            assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
            assert!(out.join("deployment.manifest.json").is_file());
        }
        other => panic!("晋升后组装应成功: {other:?}"),
    }
    assert!(!marker.exists(), "宿主不得执行构件脚本");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unsafe_identifiers_are_rejected_and_unknown_space_is_not_found() {
    let dir = tmp("ids");
    let mut svc = new_service(&dir);
    // 10.1 夹具：合法构件晋升须有补录三要件 + 报告闸门；先建空间并灌入现行构建与四类通过报告
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space("dept-a"))),
        FactoryResponse::Ok
    ));
    let (build_id, reports) = {
        let mut chain = |role: common::Role, req: FactoryRequest| match role {
            common::Role::Author => call(&mut svc, ARCH, req),
            common::Role::Reviewer => call(&mut svc, 0, req),
        };
        common::seed_build_chain(&mut chain, "dept-a", common::FIXTURE_DIGEST, "fx")
    };
    for (id, version, rel) in [
        ("x\"; touch pwned; echo \"", "1.0.0", "components/x"),
        ("../evil", "1.0.0", "components/biz-sensor"),
        ("biz-sensor", "1..0", "components/biz-sensor"),
        ("biz-sensor", "1.0.0", "../etc"),
        ("biz-sensor", "1.0.0", "/abs"),
    ] {
        let resp = call(&mut svc, DEV, FactoryRequest::AssetRegister(asset(id, version, rel, false)));
        assert_eq!(err_code(&resp), Some(abi::EINVAL), "应拒绝 {id:?} {version:?} {rel:?}: {resp:?}");
    }

    // 非法 app_id
    let evil = AssemblyPlan { app_id: "../../evil".into(), ..plan("dept-a") };
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: evil });
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "{resp:?}");
    assert!(!dir.join("spaces").join("evil").exists());

    // 合法构件晋升后，组装到不存在的空间 -> ESRCH
    let comp = dir.join("shared/components/biz-sensor");
    std::fs::create_dir_all(&comp).unwrap();
    std::fs::write(comp.join("hook.sh"), "#!/bin/sh\n").unwrap();
    assert!(matches!(
        call(&mut svc, DEV, FactoryRequest::AssetRegister(asset("biz-sensor", "1.0.0", "components/biz-sensor", false))),
        FactoryResponse::Asset(_)
    ));
    let supplement = common::legacy_supplement_request(
        "dept-a",
        "biz-sensor",
        common::FIXTURE_DIGEST,
        &build_id,
        &reports,
    );
    match call(&mut svc, ARCH, supplement) {
        FactoryResponse::MarketLegacySupplement(_) => {}
        other => panic!("旧资产补录应成功: {other:?}"),
    }
    assert!(matches!(
        call(&mut svc, ARCH, FactoryRequest::AssetPromote { id: "biz-sensor".into() }),
        FactoryResponse::Asset(_)
    ));
    let resp = call(&mut svc, OPS, FactoryRequest::AssemblyExecute { plan: plan("no-such-space") });
    assert_eq!(err_code(&resp), Some(abi::ESRCH), "{resp:?}");
    assert!(
        dir.join("spaces").join("no-such-space").join("dist").exists() == false,
        "被拒的组装不得创建 dist 目录"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn registration_writes_the_stored_record_into_the_wal() {
    let dir = tmp("walrecord");
    let mut svc = new_service(&dir);
    match call(
        &mut svc,
        DEV,
        FactoryRequest::AssetRegister(asset("biz-sensor", "1.0.0", "components/biz-sensor", true)),
    ) {
        FactoryResponse::Asset(rec) => assert!(!rec.shared_verified, "注册不得自封已晋升"),
        other => panic!("注册应成功: {other:?}"),
    }
    // WAL 里必须是入库后的记录，而不是客户端原记录
    let wal = std::fs::read_to_string(dir.join("factory.state.wal.jsonl")).unwrap();
    assert!(wal.contains("\"shared_verified\":false"), "{wal}");
    assert!(!wal.contains("\"shared_verified\":true"), "{wal}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn space_create_fails_when_the_space_path_is_a_regular_file() {
    let dir = tmp("spacedir");
    std::fs::create_dir_all(dir.join("spaces")).unwrap();
    std::fs::write(dir.join("spaces").join("dept-file"), "not a dir").unwrap();

    let mut svc = new_service(&dir);
    let resp = svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space("dept-file")));
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "{resp:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dispatch_is_refused_while_a_declared_shared_asset_is_missing() {
    let dir = tmp("mounts");
    let mut svc = new_service(&dir);
    let mut dept = space("dept-m");
    dept.shared_assets = vec!["standards".into()];
    assert!(matches!(
        svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(dept)),
        FactoryResponse::Ok
    ));

    let ws = dir.join("workspaces").join("ws");
    let dispatch = || FactoryRequest::DispatchTask {
        space_id: "dept-m".into(),
        role: RoleKind::AiReq,
        workspace: ws.to_string_lossy().into_owned(),
        prompt: "hi".into(),
        extra_quota: None,
        line: None,
    };
    let resp = call(&mut svc, DEV, dispatch());
    assert_eq!(err_code(&resp), Some(abi::EINVAL), "共享资产目录不存在时必须拒绝派发: {resp:?}");
    std::fs::create_dir_all(dir.join("shared/standards")).unwrap();
    assert!(matches!(call(&mut svc, DEV, dispatch()), FactoryResponse::Dispatched { aid: 1, .. }));
    let _ = std::fs::remove_dir_all(&dir);
}
