//! 集成测试共享夹具。
//!
//! ⚠️ 每测试二进制必须只含一个全栈测试(一个测试进程只 boot 一个 server):
//! agentd reaper 的 `waitpid(-1)` 是进程全局轮询(server.rs `reaper_loop`),
//! 同进程第二个 boot_server 的 reaper 会抢收前一 server 的子进程尸体,暂存进
//! 自己 Ctx 的 pending_exits,前者表内 agent 永远对不到账、永远不到 Zombie
//! ——轮询护栏处表现为断言失败,无条件 wait() 处表现为无限挂起(Task 10
//! 实验指纹:`sleep: missing operand` = Zombie 父闸失效后空参 fork+exec 成功)。
//! 拆分多测试二进制即进程隔离,每进程恰一 server,该耦合自然消失。

use std::time::Duration;

/// (allow(dead_code):common 为全部测试二进制共享,不引用它的二进制会报 dead_code)
#[allow(dead_code)]
pub fn boot_server(tmp: &std::path::Path) {
    let sock = tmp.join("agentd.sock");
    let proc_dir = tmp.join("agents");
    let sock2 = sock.clone();
    let pd = proc_dir.clone();
    std::thread::spawn(move || agentd::serve(&sock2, &pd, false).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "agentd socket 未就绪");
}

/// M3a:可注入 suspend 协作超时(集成注入短超时验降级;生产默认 5s 由 serve 包装)
/// (allow(dead_code):common 为全部测试二进制共享,不引用它的二进制会报 dead_code)
#[allow(dead_code)]
pub fn boot_server_with_timeout(tmp: &std::path::Path, timeout: std::time::Duration) {
    let sock = tmp.join("agentd.sock");
    let proc_dir = tmp.join("agents");
    let sock2 = sock.clone();
    let pd = proc_dir.clone();
    std::thread::spawn(move || agentd::serve_with_suspend_timeout(&sock2, &pd, false, timeout).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "agentd socket 未就绪");
}

/// 写测试 bundle:拷贝宿主真二进制为 bundle 内入口(entry="agent",containment 合法)。
pub fn write_bundle(tmp: &std::path::Path, name: &str, src_bin: &str) -> String {
    let b = tmp.join(name);
    std::fs::create_dir_all(&b).unwrap();
    std::fs::copy(src_bin, b.join("agent")).expect("拷贝宿主二进制入 bundle");
    std::fs::write(b.join("manifest.toml"), format!("name = \"{name}\"\nentry = \"agent\"\n")).unwrap();
    b.to_string_lossy().into()
}
