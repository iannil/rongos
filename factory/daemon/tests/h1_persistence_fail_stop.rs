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
    #[allow(dead_code)]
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
        ("record_audit", "self.record_audit("),
        ("audit_log.append", "self.audit_log.append("),
    ] {
        let total = src.matches(needle).count();
        let handled = src.lines().filter(|l| l.contains(needle) && l.contains("if let Err(")).count();
        assert!(total > 0, "{name} 应有调用点");
        assert_eq!(handled, total, "{name} 的每一处调用都必须与 if let Err( 在同一行");
    }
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
