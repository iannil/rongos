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

// A socket path can exist between bind and listen. Never retry a business call.
#[allow(dead_code)]
fn wait_for_agentd(sock: &std::path::Path) {
    for _ in 0..50 {
        if std::os::unix::net::UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("agentd socket 未就绪");
}

/// (allow(dead_code):common 为全部测试二进制共享,不引用它的二进制会报 dead_code)
#[allow(dead_code)]
pub fn boot_server(tmp: &std::path::Path) {
    let sock = tmp.join("agentd.sock");
    let proc_dir = tmp.join("agents");
    let sock2 = sock.clone();
    let pd = proc_dir.clone();
    std::thread::spawn(move || agentd::serve(&sock2, &pd, false).unwrap());
    wait_for_agentd(&sock);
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
    wait_for_agentd(&sock);
}

/// 返回当前测试目标架构下的 debug 产物路径(双架构 x86_64 / aarch64 通用)。
#[allow(dead_code)]
pub fn target_bin(name: &str) -> String {
    #[cfg(target_arch = "aarch64")]
    let triple = "aarch64-unknown-linux-musl";
    #[cfg(target_arch = "x86_64")]
    let triple = "x86_64-unknown-linux-musl";
    format!("{}/../target/{triple}/debug/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// Resolve a host fixture path across Linux and macOS layouts.
#[allow(dead_code)]
pub fn resolve_fixture_source(src_bin: &str) -> String {
    if std::path::Path::new(src_bin).exists() {
        return src_bin.to_string();
    }
    if let Some(name) = src_bin.strip_prefix("/bin/") {
        let usr = format!("/usr/bin/{name}");
        if std::path::Path::new(&usr).exists() {
            return usr;
        }
    }
    src_bin.to_string()
}

/// Copy a shell fixture without copying macOS code-signed system binaries.
#[allow(dead_code)]
pub fn copy_shell_fixture(destination: &std::path::Path) {
    #[cfg(target_os = "macos")]
    {
        std::fs::write(destination, "#!/bin/sh\nexec /bin/sh \"$@\"\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(destination, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::copy("/bin/sh", destination).unwrap();
    }
}

/// 写测试 bundle:拷贝入口二进制入 bundle。
/// 对 `/bin/sleep` / `/bin/true` 优先使用本仓静态 musl 的 `longrun` / `echo` 产物,
/// 避免 Ubuntu 25.10+/26.04 `uutils-coreutils` multi-call 宿主二进制跨路径拷贝后立即退出。
#[allow(dead_code)]
pub fn write_bundle(tmp: &std::path::Path, name: &str, src_bin: &str) -> String {
    let b = tmp.join(name);
    std::fs::create_dir_all(&b).unwrap();
    #[cfg(target_os = "macos")]
    if matches!(src_bin, "/bin/sleep" | "/bin/true" | "/bin/sh") {
        let resolved_host = resolve_fixture_source(src_bin);
        let entry = std::path::Path::new(src_bin).file_name().unwrap().to_string_lossy();
        let script = format!("#!/bin/sh\nexec {resolved_host} \"$@\"\n");
        std::fs::write(b.join(entry.as_ref()), script).unwrap();
        std::fs::write(b.join("manifest.toml"), format!("name = \"{name}\"\nentry = \"{entry}\"\n")).unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(b.join(entry.as_ref()), mode).unwrap();
        return b.to_string_lossy().into();
    }
    let resolved = match src_bin {
        "/bin/sleep" => {
            let p = target_bin("longrun");
            if std::path::Path::new(&p).exists() { p } else { resolve_fixture_source(src_bin) }
        }
        "/bin/true" => {
            let p = target_bin("echo");
            if std::path::Path::new(&p).exists() { p } else { resolve_fixture_source(src_bin) }
        }
        other => resolve_fixture_source(other),
    };
    let entry = std::path::Path::new(&resolved)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("agent");
    std::fs::copy(&resolved, b.join(entry)).expect("拷贝入口二进制入 bundle");
    std::fs::write(b.join("manifest.toml"), format!("name = \"{name}\"\nentry = \"{entry}\"\n")).unwrap();
    b.to_string_lossy().into()
}

/// M3b:真 gateway 夹具(fake mock 上游,固定 usage 100/20——与 mock-upstream bin 同值)。
/// proc_dir 必须与 agentd 共用:gateway 的 SO_PEERCRED 以 procexport 的 pid= 行为事实源。
#[allow(dead_code)]
pub fn boot_gateway(tmp: &std::path::Path, sock: &std::path::Path) {
    let proc_dir = tmp.join("agents");
    let ledger = tmp.join("gateway-ledger.json");
    let upstream_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut s) = stream else { continue };
                use std::io::{Read, Write};
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = serde_json::json!({
                    "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
                    "content": [{ "type": "text", "text": "mock-reply" }],
                    "stop_reason": "end_turn",
                    "usage": { "input_tokens": 100, "output_tokens": 20 }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = s.write_all(http.as_bytes());
            }
        });
        port
    };
    let cfg = gateway::Config {
        provider: gateway::Provider::Anthropic,
        upstream_url: format!("http://127.0.0.1:{upstream_port}"),
        api_key: None,
        model: "mock".into(),
        probe: false,
        local_url: None,
        local_model: None,
        route: gateway::route::Route::RemoteOnly,
        remote_configured: true,
        embedding_url: None,
        embedding_model: None,
        model_aliased: false,
    };
    let pd = proc_dir.clone();
    let led = ledger.clone();
    let sock2 = sock.to_path_buf();
    std::thread::spawn(move || gateway::run(&sock2, &pd, &led, cfg).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "gateway socket 未就绪");
}
