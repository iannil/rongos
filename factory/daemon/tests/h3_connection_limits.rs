//! H3 真实进程回归：HTTP 门户与 UDS 接入循环的读取总时限与连接上限。
//! 宿主上不执行任何命令：没有工具插件，不派发工单。

use factory_core::governance::ActorRole;
use factoryd::auth::TokenStore;
use factoryd::limits::{ReadTimeout, MAX_HTTP_CONNECTIONS, MAX_UDS_CONNECTIONS};
use factoryd::{FactoryRequest, FactoryResponse};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("workspaces")).unwrap();
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    std::fs::create_dir_all(dir.join("tools.d")).unwrap();
    std::fs::create_dir_all(dir.join("proc")).unwrap();
    dir
}

fn sock_path(dir: &Path) -> PathBuf {
    dir.join("factoryd.sock")
}

/// factoryd 子进程：测试 panic 时也 kill 并回收，不留下孤儿。
struct Factoryd(Child);

impl Drop for Factoryd {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// stderr 写进状态目录下的文件：既不会因管道写满而卡住，出错时也留得下现场。
fn spawn_factoryd_with(dir: &Path, metrics_addr: &str) -> Factoryd {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        // 非 root：登记当前 uid 为 admin；root 时 uid 0 自带 Admin，不需要表。
        std::fs::write(
            dir.join("actors.toml"),
            format!("[[actor]]\nuid = {uid}\nname = \"h3-test\"\nrole = \"admin\"\n"),
        )
        .unwrap();
    }
    let mut store = TokenStore::empty();
    store.insert("h3-real-token", "h3-test".into(), ActorRole::Admin).unwrap();
    store.save(&dir.join("tokens.toml")).unwrap();

    let stderr = std::fs::File::create(dir.join("factoryd.stderr")).unwrap();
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
        .env("RONGOS_FACTORY_METRICS_ADDR", metrics_addr)
        .env_remove("RONGOS_FACTORY_SOCK_GROUP")
        .env_remove("RONGOS_WORKER_BUNDLE");
    Factoryd(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr))
            .spawn()
            .expect("拉起 factoryd"),
    )
}

/// 绑定 127.0.0.1:0 取一个空闲端口后立即释放。
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// HTTP 门户在 UDS 套接字之后才绑定：连不上就重试到超时。
fn connect_http(port: u16) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => return s,
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("HTTP 门户在 10 秒内没有监听 127.0.0.1:{port}: {e}"),
        }
    }
}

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

fn call(dir: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = UnixStream::connect(sock_path(dir)).expect("连接 factoryd");
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<FactoryResponse>(&mut s).unwrap()
}

/// 读到服务端关闭连接为止。服务端一直不关时，15 秒后读超时并让测试失败。
fn read_all(mut s: TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

fn healthz(port: u16) -> String {
    let mut s = connect_http(port);
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").unwrap();
    read_all(s)
}

/// 第 `cap + 1` 个连接：服务端应立即关闭它，不写任何字节。
/// 返回"是否被关闭"；被保留（读超时）或收到字节时直接 panic。HTTP 与 UDS 通用。
/// `set_read_timeout` 在 `TcpStream` 与 `UnixStream` 上各自固有、不来自 `Read`，
/// 泛型参数必须带上 `ReadTimeout` 才能解析到它。
fn assert_dropped<S: Read + ReadTimeout>(mut s: S, cap: usize) {
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let start = Instant::now();
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("第 {} 个连接不应收到任何字节（收到 {n} 字节）", cap + 1),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
            panic!("第 {} 个连接被保留：名额没有在 {cap} 处封顶", cap + 1);
        }
        Err(e) => panic!("第 {} 个连接读取出错: {e}", cap + 1),
    }
    assert!(start.elapsed() < Duration::from_secs(1), "超额的连接应被立即关闭: {:?}", start.elapsed());
}

#[test]
fn a_slow_http_client_gets_a_request_timeout() {
    let dir = tmp("http-timeout");
    let port = free_port();
    let _factoryd = spawn_factoryd_with(&dir, &format!("127.0.0.1:{port}"));
    wait_ready(&dir);

    let mut s = connect_http(port);
    // 请求头没发完就停住。
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
    let start = Instant::now();
    let resp = read_all(s);
    let elapsed = start.elapsed();
    assert!(resp.contains("408 Request Timeout"), "慢客户端应收到 408: {resp}");
    assert!(elapsed >= Duration::from_secs(4), "不应在总时限之前断开: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(12), "应在总时限之后很快断开: {elapsed:?}");

    assert!(healthz(port).contains("200 OK"), "门户应继续服务");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_http_portal_drops_connections_beyond_the_cap() {
    let dir = tmp("http-cap");
    let port = free_port();
    let _factoryd = spawn_factoryd_with(&dir, &format!("127.0.0.1:{port}"));
    wait_ready(&dir);
    assert!(healthz(port).contains("200 OK"), "门户应已就绪");
    // 等就绪探测与 /healthz 的连接线程收尾并归还名额。
    std::thread::sleep(Duration::from_millis(200));

    // 占满全部名额：一个字节都不发。
    let mut idle: Vec<TcpStream> = (0..MAX_HTTP_CONNECTIONS).map(|_| connect_http(port)).collect();
    std::thread::sleep(Duration::from_millis(500)); // 等监听线程把它们全部 accept

    assert_dropped(TcpStream::connect(("127.0.0.1", port)).expect("内核应接受超额的连接"), MAX_HTTP_CONNECTIONS);

    // 释放一个名额：门户恢复服务。
    idle.pop();
    std::thread::sleep(Duration::from_millis(200));
    assert!(healthz(port).contains("200 OK"), "释放一个名额后门户应恢复");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_silent_uds_client_is_disconnected() {
    let dir = tmp("uds-timeout");
    let port = free_port();
    let _factoryd = spawn_factoryd_with(&dir, &format!("127.0.0.1:{port}"));
    wait_ready(&dir);

    let mut s = UnixStream::connect(sock_path(&dir)).expect("连接 factoryd");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let start = Instant::now();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).unwrap();
    let elapsed = start.elapsed();
    assert!(resp.is_empty(), "不完整的请求不应收到响应: {resp:?}");
    assert!(elapsed >= Duration::from_secs(4), "不应在总时限之前断开: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(12), "应在总时限之后很快断开: {elapsed:?}");

    assert!(matches!(call(&dir, FactoryRequest::SpaceList), FactoryResponse::Spaces(_)), "控制面应继续服务");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_uds_loop_drops_connections_beyond_the_cap() {
    let dir = tmp("uds-cap");
    let port = free_port();
    let _factoryd = spawn_factoryd_with(&dir, &format!("127.0.0.1:{port}"));
    wait_ready(&dir);
    assert!(matches!(call(&dir, FactoryRequest::SpaceList), FactoryResponse::Spaces(_)), "控制面应已就绪");
    // 等就绪探测与 SpaceList 的连接线程收尾并归还名额。
    std::thread::sleep(Duration::from_millis(200));

    let mut idle: Vec<UnixStream> = (0..MAX_UDS_CONNECTIONS)
        .map(|_| UnixStream::connect(sock_path(&dir)).expect("连接 factoryd"))
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    assert_dropped(UnixStream::connect(sock_path(&dir)).expect("内核应接受超额的连接"), MAX_UDS_CONNECTIONS);

    idle.pop();
    std::thread::sleep(Duration::from_millis(200));
    assert!(matches!(call(&dir, FactoryRequest::SpaceList), FactoryResponse::Spaces(_)), "释放一个名额后控制面应恢复");
    let _ = std::fs::remove_dir_all(&dir);
}
