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

#[allow(dead_code)]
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

#[allow(dead_code)]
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
