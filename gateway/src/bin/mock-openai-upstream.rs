//! 线 2 门禁用的 OpenAI 兼容 mock 上游(规格 §9.1)。
//! 只在门禁里用:不进镜像、不进任何包、不进 tarball。
//!
//! 用法:mock-openai-upstream [--listen <ipv4:port>](缺省 127.0.0.1:8390)
//!   主端口   POST /v1/chat/completions        → 200(请求体带 "stream": true 时回 SSE)
//!            POST /v1/deny/chat/completions   → 401
//!            其它路径                         → 404
//!   控制端口 = 主端口 + 1
//!            GET /count          → chat=<n> deny=<n> pid=<本进程 pid>\n
//!            GET /control/down   → 关掉主监听(模拟外网不可用)
//!            GET /control/up     → 重新监听
//!            GET /control/reset  → 计数清零
//! 单线程、非阻塞 accept;每个响应都带 Connection: close。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static CHAT: AtomicU64 = AtomicU64::new(0);
static DENY: AtomicU64 = AtomicU64::new(0);

const CHAT_JSON: &str = r#"{"choices":[{"message":{"content":"mock"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}"#;
const SSE_BODY: &str = concat!(
    "data: {\"choices\":[{\"delta\":{\"content\":\"mock\"}}]}\n\n",
    "data: {\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\n",
    "data: [DONE]\n\n",
);

fn usage() -> ! {
    eprintln!("usage: mock-openai-upstream [--listen <ipv4:port>]");
    std::process::exit(2);
}

/// 带 SO_REUSEADDR 的监听:主监听关掉再打开时,端口上残留的 TIME_WAIT 连接不会挡住重新绑定。
fn bind_reuse(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use std::os::unix::io::FromRawFd;
    let SocketAddr::V4(a) = addr else {
        return Err(std::io::Error::other("只支持 IPv4 监听地址"));
    };
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: a.port().to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
            sin_zero: [0; 8],
            // BSD 系(含 macOS)的 sockaddr_in 多一个长度字段
            #[cfg(not(target_os = "linux"))]
            sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
        };
        let bound = libc::bind(
            fd,
            &sin as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) == 0;
        let listening = bound && libc::listen(fd, 16) == 0;
        if !listening {
            let e = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        let l = TcpListener::from_raw_fd(fd);
        l.set_nonblocking(true)?;
        Ok(l)
    }
}

fn bind_main(addr: SocketAddr) -> TcpListener {
    bind_reuse(addr).unwrap_or_else(|e| {
        eprintln!("mock: 主端口 {addr} 监听失败: {e}");
        std::process::exit(1);
    })
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 读一个请求(头 + Content-Length 的体),返回 (首行, 体)。60 秒读超时;读不到完整请求返回 None。
///
/// 监听器是非阻塞的(`bind_reuse`),而 macOS 的 `accept` 会把 `O_NONBLOCK` 传给新连接(本机已实测):
/// 不显式切回阻塞的话,请求字节还没到的连接第一次 `read` 就返回 `WouldBlock`,这里当成读失败直接
/// 关连接——门禁里表现为网关 `io: Peer disconnected`、mock 计数为 0(连上后立刻发请求能拿到 200,
/// 晚 0.3 秒发就被关)。Linux 的 `accept` 不继承 `O_NONBLOCK`,所以这条只在宿主上犯。
/// 读超时与网关的单次调用超时(`upstream::Timeouts::DEFAULT.per_call`)对齐,只对阻塞读生效。
/// 代价:一个连上却不发数据的连接会占住单线程的 mock 至多 60 秒(每次 `read` 各计一次;
/// 持续有数据到达的慢连接不会被掐)。
fn read_request(s: &mut TcpStream, buf: &mut [u8]) -> Option<(String, Vec<u8>)> {
    // 必须先切回阻塞:非阻塞套接字上 SO_RCVTIMEO 不起作用,读不到数据会立刻返回 WouldBlock。
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(60))).ok()?;
    let mut data: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(p) = find(&data, b"\r\n\r\n") {
            break p;
        }
        if data.len() >= buf.len() {
            return None;
        }
        match s.read(buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
    };
    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
    let first = head.lines().next().unwrap_or("").to_string();
    let mut len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if len > 16 * 1024 * 1024 {
        return None;
    }
    let mut body = data[head_end + 4..].to_vec();
    while body.len() < len {
        match s.read(buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    body.truncate(len);
    Some((first, body))
}

fn write_response(s: &mut TcpStream, status: &str, ctype: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes());
    let _ = s.write_all(body.as_bytes());
    let _ = s.flush();
}

fn handle_main(s: &mut TcpStream, buf: &mut [u8]) {
    let Some((first, body)) = read_request(s, buf) else { return };
    let path = first.split_whitespace().nth(1).unwrap_or("");
    match path {
        "/v1/chat/completions" => {
            CHAT.fetch_add(1, Ordering::Relaxed);
            let stream = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("stream").and_then(|s| s.as_bool()))
                .unwrap_or(false);
            if stream {
                write_response(s, "200 OK", "text/event-stream", SSE_BODY);
            } else {
                write_response(s, "200 OK", "application/json", CHAT_JSON);
            }
        }
        "/v1/deny/chat/completions" => {
            DENY.fetch_add(1, Ordering::Relaxed);
            write_response(s, "401 Unauthorized", "application/json", r#"{"error":{"message":"mock deny"}}"#);
        }
        _ => write_response(s, "404 Not Found", "application/json", r#"{"error":{"message":"not found"}}"#),
    }
}

enum Ctl {
    Down,
    Up,
    None,
}

fn handle_ctl(s: &mut TcpStream, buf: &mut [u8]) -> Ctl {
    let Some((first, _)) = read_request(s, buf) else { return Ctl::None };
    let path = first.split_whitespace().nth(1).unwrap_or("");
    match path {
        "/count" => {
            // T7-1:带上本进程 pid,宿主门禁的就绪探针靠它确认应答的是本门禁自己起的 mock
            // (端口上残留的旧 mock 或并发的另一个门禁应答不算就绪)。
            let body = format!(
                "chat={} deny={} pid={}\n",
                CHAT.load(Ordering::Relaxed),
                DENY.load(Ordering::Relaxed),
                std::process::id()
            );
            write_response(s, "200 OK", "text/plain", &body);
            Ctl::None
        }
        "/control/down" => {
            write_response(s, "200 OK", "text/plain", "down\n");
            Ctl::Down
        }
        "/control/up" => {
            write_response(s, "200 OK", "text/plain", "up\n");
            Ctl::Up
        }
        "/control/reset" => {
            CHAT.store(0, Ordering::Relaxed);
            DENY.store(0, Ordering::Relaxed);
            write_response(s, "200 OK", "text/plain", "reset\n");
            Ctl::None
        }
        _ => {
            write_response(s, "404 Not Found", "text/plain", "not found\n");
            Ctl::None
        }
    }
}

fn main() {
    let mut listen = "127.0.0.1:8390".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--listen" => listen = args.next().unwrap_or_else(|| usage()),
            "--help" | "-h" => {
                println!("usage: mock-openai-upstream [--listen <ipv4:port>]");
                return;
            }
            _ => usage(),
        }
    }
    let main_addr: SocketAddr = listen.parse().unwrap_or_else(|_| usage());
    let ctl_addr = SocketAddr::new(main_addr.ip(), main_addr.port() + 1);
    let ctl = bind_reuse(ctl_addr).unwrap_or_else(|e| {
        eprintln!("mock: 控制端口 {ctl_addr} 监听失败: {e}");
        std::process::exit(1);
    });
    let mut main_listener: Option<TcpListener> = Some(bind_main(main_addr));
    eprintln!("mock: listening chat={main_addr} ctl={ctl_addr}");
    let mut buf = vec![0u8; 65536];
    loop {
        let mut idle = true;
        if let Some(l) = main_listener.as_ref() {
            match l.accept() {
                Ok((mut s, _)) => {
                    idle = false;
                    handle_main(&mut s, &mut buf);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => eprintln!("mock: 主端口 accept 失败: {e}"),
            }
        }
        match ctl.accept() {
            Ok((mut s, _)) => {
                idle = false;
                match handle_ctl(&mut s, &mut buf) {
                    Ctl::Down => {
                        main_listener = None;
                        eprintln!("mock: down");
                    }
                    Ctl::Up => {
                        // 已经在监听时不重绑:重绑会撞上自己的监听器(EADDRINUSE),bind_main 会打印失败并退出。
                        if main_listener.is_none() {
                            main_listener = Some(bind_main(main_addr));
                        }
                        eprintln!("mock: up");
                    }
                    Ctl::None => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => eprintln!("mock: 控制端口 accept 失败: {e}"),
        }
        if idle {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
