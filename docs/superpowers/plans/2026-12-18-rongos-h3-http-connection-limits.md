# H3 HTTP 与 UDS 连接界限 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 给 factoryd 的 HTTP 门户与 UDS 接入循环加上请求读取总时限、响应写超时和并发连接上限，并给等待健康探测门闩的探测数加上限。

**Architecture:** 新模块 `factory/daemon/src/limits.rs` 提供两个共用件：`DeadlineReader`（每次 `read` 前把剩余时间设为套接字读超时，到点返回超时）与 `ConnSlots`（活动连接计数，名额随连接线程走、丢弃即归还）。`http.rs` 的 `read_http` 改用它并返回类型化错误，连接线程加写超时，接入循环满额时直接关闭新连接；`main.rs` 的 UDS 接入循环用同一套件；`lib.rs` 的健康探测在等门闩前先占等待名额，超出返回 `EAGAIN`。

**Tech Stack:** Rust，std only（`TcpStream` / `UnixStream` 的 `set_read_timeout` / `set_write_timeout`，`std::sync::atomic`），无新依赖。

**Spec:** 无独立规格文件。设计于 2026-12-18 在对话里经用户批准，要点逐条写在本计划的 Global Constraints 与各任务里。

## Global Constraints

- 宿主侧不得新增任何执行命令的路径。测试用的工具插件一律 `mcp_http` + 不可达 URL（`http://127.0.0.1:1/`），不允许 `mcp_stdio`。
- 不跑真实 LLM。不推送、不合并。分支 `fix/h3-http-connection-limits`，基线本地 `master` `6be974f`。
- 数值是常量，不读配置、不加环境变量：`MAX_HTTP_CONNECTIONS = 64`、`MAX_UDS_CONNECTIONS = 64`、`REQUEST_READ_BUDGET = 5 秒`、`RESPONSE_WRITE_TIMEOUT = 10 秒`、`MAX_HEALTH_WAITERS = 4`。
- 满额时直接关闭新连接，不起线程、不写响应。
- 不改 `abi::read_msg`；不碰 `agentd`；不改线程栈大小；不改 keep-alive（每个连接只服务一个请求，响应带 `Connection: close`）；`spawn_portal_server` 的签名不变。
- 现有测试的断言不改。
- 对外可见的行为变化只有五处：HTTP 读超时回 `408 Request Timeout`；请求不完整或请求头超过 64 KiB 回 `400 Bad Request`（此前两者都回 404）；UDS 读超时直接关闭连接（与此前读失败相同）；两个监听器满额时直接关闭新连接；等待健康探测门闩的探测超过 4 个时返回 `EAGAIN`（HTTP 409）。
- 验证：本机 `cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline` 全部通过、无警告；容器门禁 `{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log 2>&1`，必须 `exit=0`。
- 提交信息：英文祈使句单行主题，无署名行。

## File Structure

| 文件 | 动作 | 职责 |
|---|---|---|
| `factory/daemon/src/limits.rs` | 新建 | `ReadTimeout`、`DeadlineReader`、`ConnSlots` / `ConnSlot`、四个常量、单测 |
| `factory/daemon/src/http.rs` | 修改 | `read_http` 带总时限并返回 `Result`；408 / 400；写超时；接入循环的连接上限与 `Builder::spawn`；单测 |
| `factory/daemon/src/lib.rs` | 修改 | `pub mod limits;`；`health_waiters` 字段；`MAX_HEALTH_WAITERS`；`probe_health`；两处 `Health` 分支；单测 |
| `factory/daemon/src/main.rs` | 修改 | UDS 接入循环的连接上限、读总时限、写超时、`Builder::spawn` |
| `factory/daemon/tests/h3_connection_limits.rs` | 新建 | 四条真实进程测试（HTTP 与 UDS 各两条） |
| `docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md` | 修改 | §6 补一句等待上限 |
| `docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log` | 新建 | 容器门禁输出 |

---

### Task 1: 共用界限模块

**Files:**
- Create: `factory/daemon/src/limits.rs`
- Modify: `factory/daemon/src/lib.rs:42-44`（模块声明）

**Interfaces:**
- Consumes: 无。
- Produces:
  - `pub const MAX_HTTP_CONNECTIONS: usize = 64;`、`pub const MAX_UDS_CONNECTIONS: usize = 64;`、`pub const REQUEST_READ_BUDGET: Duration = Duration::from_secs(5);`、`pub const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);`
  - `pub trait ReadTimeout { fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>; }`，为 `TcpStream` 与 `UnixStream` 实现。
  - `pub struct DeadlineReader<'a, S>`，`pub fn new(stream: &'a mut S, budget: Duration) -> Self`；`impl<S: Read + ReadTimeout> Read for DeadlineReader<'_, S>`。
  - `#[derive(Clone)] pub struct ConnSlots`：`pub fn new(max: usize) -> Self`、`pub fn acquire(&self) -> Option<ConnSlot>`；`pub struct ConnSlot`（`Drop` 时归还名额）。

- [ ] **Step 1: 写失败的测试**

新建 `factory/daemon/src/limits.rs`，先只写测试模块（被测项还不存在，编译不过）：

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_silent_peer_times_out_at_the_deadline() {
        let (mut a, _b) = UnixStream::pair().unwrap();
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let err = DeadlineReader::new(&mut a, Duration::from_millis(200)).read(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    }

    #[test]
    fn data_within_the_deadline_is_read() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"abc").unwrap();
        let mut buf = [0u8; 16];
        let n = DeadlineReader::new(&mut a, Duration::from_secs(5)).read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"abc");
    }

    #[test]
    fn a_dripping_peer_still_hits_the_deadline() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let drip = std::thread::spawn(move || {
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(50));
                if b.write_all(b"x").is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let mut reader = DeadlineReader::new(&mut a, Duration::from_millis(300));
        let err = loop {
            match reader.read(&mut buf) {
                Ok(_) => continue,
                Err(e) => break e,
            }
        };
        assert!(matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        drop(reader);
        drop(a);
        let _ = drip.join();
    }

    #[test]
    fn slots_run_out_and_come_back() {
        let slots = ConnSlots::new(2);
        let a = slots.acquire().expect("第 1 个名额");
        let b = slots.acquire().expect("第 2 个名额");
        assert!(slots.acquire().is_none(), "满额后不得再发名额");
        drop(a);
        let c = slots.acquire().expect("归还后可以再占");
        drop(b);
        drop(c);
        assert!(slots.acquire().is_some());
    }
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline --lib limits`

Expected: FAIL，编译错误（`DeadlineReader`、`ConnSlots` 等不存在）。

- [ ] **Step 3: 写实现**

在 `factory/daemon/src/limits.rs` 的测试模块之前写：

```rust
//! 连接资源界限：请求读取总时限与并发连接上限。HTTP 门户与 UDS 接入循环共用。

use std::io::{self, Read};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 同时在途的 HTTP 连接上限。满额时新连接直接关闭，不起线程。
pub const MAX_HTTP_CONNECTIONS: usize = 64;
/// 同时在途的 UDS 连接上限。满额时新连接直接关闭，不起线程。
pub const MAX_UDS_CONNECTIONS: usize = 64;
/// 读取一个请求（头与正文）的总时限，HTTP 与 UDS 相同。
pub const REQUEST_READ_BUDGET: Duration = Duration::from_secs(5);
/// 写回一个响应的时限，HTTP 与 UDS 相同。
pub const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// 可以设置读超时的套接字。`TcpStream` 与 `UnixStream` 都有这个方法，但 std 没有对应的 trait。
pub trait ReadTimeout {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

impl ReadTimeout for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

impl ReadTimeout for UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
}

/// 带总时限的读取器：每次 `read` 前把剩余时间设为底层套接字的读超时。
/// 单靠每次读超时挡不住每几秒发一个字节的慢速连接，所以按总时限收口；到点返回 `TimedOut`。
pub struct DeadlineReader<'a, S> {
    stream: &'a mut S,
    deadline: Instant,
}

impl<'a, S> DeadlineReader<'a, S> {
    pub fn new(stream: &'a mut S, budget: Duration) -> Self {
        Self { stream, deadline: Instant::now() + budget }
    }
}

impl<S: Read + ReadTimeout> Read for DeadlineReader<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "读取请求超时"));
        }
        // 不足 1 毫秒按 1 毫秒算：零时长会被内核拒绝。
        self.stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        self.stream.read(buf)
    }
}

/// 一个监听器的并发连接名额。只在监听线程里调用 `acquire`；连接线程只归还名额。
#[derive(Clone)]
pub struct ConnSlots {
    active: Arc<AtomicUsize>,
    max: usize,
}

impl ConnSlots {
    pub fn new(max: usize) -> Self {
        Self { active: Arc::new(AtomicUsize::new(0)), max }
    }

    /// 占用一个名额；已满则返回 `None`。名额随返回的 `ConnSlot` 走，丢弃即归还。
    pub fn acquire(&self) -> Option<ConnSlot> {
        if self.active.load(Ordering::SeqCst) >= self.max {
            return None;
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        Some(ConnSlot { active: self.active.clone() })
    }
}

/// 在途连接的名额。`Drop` 时归还：线程正常结束、panic，或闭包根本没被起出来，名额都不会泄漏。
pub struct ConnSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}
```

在 `factory/daemon/src/lib.rs` 的模块声明处（`pub mod auth;`、`pub mod cred;`、`pub mod http;` 之后）加一行：

```rust
pub mod limits;
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline --lib limits`

Expected: 4 passed，0 failed，0 警告。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/limits.rs factory/daemon/src/lib.rs
git commit -m "feat(factoryd): add request deadline and connection slot limits"
```

---

### Task 2: HTTP 门户的时限与连接上限

**Files:**
- Modify: `factory/daemon/src/http.rs`
- Test: `factory/daemon/src/http.rs` 的 `mod tests`

**Interfaces:**
- Consumes: Task 1 的 `crate::limits::{ConnSlots, DeadlineReader, MAX_HTTP_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT}`。
- Produces（均为 `http.rs` 私有）：`#[derive(Debug, PartialEq, Eq)] struct HttpRequest { method: String, path: String, authorization: Option<String>, body: String }`；`#[derive(Debug, PartialEq, Eq)] enum ReadError { Timeout, Incomplete }`；`fn read_http(stream: &mut TcpStream, budget: Duration) -> Result<HttpRequest, ReadError>`。

- [ ] **Step 1: 写失败的测试**

把 `factory/daemon/src/http.rs` 的 `mod tests` 的导入行

```rust
    use super::{is_loopback, status_for_resp, PORTAL_HTML};
```

改为

```rust
    use super::{is_loopback, read_http, status_for_resp, ReadError, PORTAL_HTML};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};
```

并在 `mod tests` 末尾（最后一个 `}` 之前）加：

```rust
    /// 一对已连接的 loopback TCP 套接字：（服务端，客户端）。
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (server, client)
    }

    #[test]
    fn a_complete_request_is_parsed() {
        let (mut server, mut client) = tcp_pair();
        client
            .write_all(b"POST /api/v1/spaces HTTP/1.1\r\nAuthorization: Bearer t\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
        let req = read_http(&mut server, Duration::from_secs(5)).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/api/v1/spaces");
        assert_eq!(req.authorization.as_deref(), Some("Bearer t"));
        assert_eq!(req.body, "{}");
    }

    #[test]
    fn a_request_that_stops_mid_headers_times_out() {
        let (mut server, mut client) = tcp_pair();
        client.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
        let start = Instant::now();
        assert_eq!(read_http(&mut server, Duration::from_millis(200)), Err(ReadError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    }

    #[test]
    fn a_request_cut_off_by_the_client_is_incomplete() {
        let (mut server, mut client) = tcp_pair();
        client.write_all(b"GET /healthz HTTP/1.1\r\n").unwrap();
        drop(client);
        assert_eq!(read_http(&mut server, Duration::from_secs(5)), Err(ReadError::Incomplete));
    }

    #[test]
    fn a_body_that_stops_short_is_incomplete() {
        let (mut server, mut client) = tcp_pair();
        client.write_all(b"POST /api/v1/spaces HTTP/1.1\r\nContent-Length: 10\r\n\r\n{}").unwrap();
        drop(client);
        assert_eq!(read_http(&mut server, Duration::from_secs(5)), Err(ReadError::Incomplete));
    }

    #[test]
    fn a_dripping_client_still_times_out_on_the_total_budget() {
        let (mut server, mut client) = tcp_pair();
        let drip = std::thread::spawn(move || {
            client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(50));
                if client.write_all(b"x").is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        assert_eq!(read_http(&mut server, Duration::from_millis(300)), Err(ReadError::Timeout));
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        drop(server);
        let _ = drip.join();
    }

    #[test]
    fn headers_past_the_limit_are_rejected() {
        let (mut server, client) = tcp_pair();
        // 一次写 64 KiB 以上可能撑满套接字缓冲，所以另起线程写，服务端同时读。
        let writer = std::thread::spawn(move || {
            let mut client = client;
            let _ = client.write_all(&vec![b'a'; 64 * 1024 + 1]);
        });
        assert_eq!(read_http(&mut server, Duration::from_secs(5)), Err(ReadError::Incomplete));
        let _ = writer.join();
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline --lib http::`

Expected: FAIL，编译错误（`read_http` 仍是一个参数并返回元组，`ReadError` 不存在）。

- [ ] **Step 3: 写实现**

在 `factory/daemon/src/http.rs` 的导入区加：

```rust
use crate::limits::{ConnSlots, DeadlineReader, MAX_HTTP_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT};
use std::time::Duration;
```

把整个 `read_http` 函数（从 `fn read_http(` 到它的结尾 `}`）替换为：

```rust
/// 请求头字节上限。超过即拒绝，不再读下去。
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// 读到的请求：方法、路径、`Authorization` 头与正文。
#[derive(Debug, PartialEq, Eq)]
struct HttpRequest {
    method: String,
    path: String,
    authorization: Option<String>,
    body: String,
}

/// 请求没读完整的原因。两种都回一个错误状态后关闭连接。
#[derive(Debug, PartialEq, Eq)]
enum ReadError {
    /// 到总时限仍未读完。
    Timeout,
    /// 连接中断、读出错，或请求头超过 `MAX_HEADER_BYTES`。
    Incomplete,
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// 读一个请求（头与正文），总时限 `budget`。读不完整时返回原因，不返回半个请求。
fn read_http(stream: &mut TcpStream, budget: Duration) -> Result<HttpRequest, ReadError> {
    let mut reader = DeadlineReader::new(stream, budget);
    let mut buf = [0u8; 4096];
    let mut got = Vec::new();
    let end = loop {
        match reader.read(&mut buf) {
            Ok(0) => return Err(ReadError::Incomplete),
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if got.len() > MAX_HEADER_BYTES {
                    return Err(ReadError::Incomplete);
                }
            }
            Err(e) if is_timeout(&e) => return Err(ReadError::Timeout),
            Err(_) => return Err(ReadError::Incomplete),
        }
    };
    let hdrs = String::from_utf8_lossy(&got[..end]).into_owned();
    let mut lines = hdrs.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut cl: usize = 0;
    let mut authorization = None;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_string());
            }
        }
    }
    while got.len() < end + cl {
        match reader.read(&mut buf) {
            Ok(0) => return Err(ReadError::Incomplete),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) if is_timeout(&e) => return Err(ReadError::Timeout),
            Err(_) => return Err(ReadError::Incomplete),
        }
    }
    let body = String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned();
    Ok(HttpRequest { method, path, authorization, body })
}
```

在 `spawn_portal_server` 里，把 `eprintln!("factoryd: Web portal & REST API listening on http://{addr}");` 之后、从 `std::thread::spawn(move || {` 到 `let (method, path, authorization, body) = read_http(&mut s);` 这一行（含）为止的代码，替换为：

```rust
    std::thread::spawn(move || {
        let slots = ConnSlots::new(MAX_HTTP_CONNECTIONS);
        for stream in listener.incoming().flatten() {
            let Some(slot) = slots.acquire() else {
                drop(stream); // 满额：直接关闭，不起线程、不写响应
                continue;
            };
            let svc = svc.clone();
            let spawned = std::thread::Builder::new().spawn(move || {
                let _slot = slot;
                let mut s = stream;
                let _ = s.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
                let (method, path, authorization, body) = match read_http(&mut s, REQUEST_READ_BUDGET) {
                    Ok(req) => (req.method, req.path, req.authorization, req.body),
                    Err(e) => {
                        let (status, text) = match e {
                            ReadError::Timeout => ("408 Request Timeout", "request timeout\n"),
                            ReadError::Incomplete => ("400 Bad Request", "bad request\n"),
                        };
                        write_http(&mut s, status, "text/plain; charset=utf-8", text);
                        return;
                    }
                };
```

这之后直到内层线程闭包结束的其余代码（`match (method.as_str(), path.as_str())` 的全部分支、`exit_if_halted` 调用）逐字不变；原来关闭内层线程闭包的 `});` 位置不变，它现在关闭的是 `Builder::spawn` 的闭包。起线程失败时闭包被丢弃，`slot` 与 `stream` 随之释放。在 `for` 循环的结束 `}` 之后（外层线程结束之前）加：

```rust
            if let Err(e) = spawned {
                eprintln!("factoryd: HTTP 门户起线程失败: {e}");
            }
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline --lib http::`

Expected: 9 passed（原有 3 条加新增 6 条），0 failed，0 警告。

再跑一次全量：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: 全部通过，0 警告。

- [ ] **Step 5: 提交**

```bash
git add factory/daemon/src/http.rs
git commit -m "fix(factoryd): bound HTTP portal connections by time and count"
```

---

### Task 3: 健康探测的等待上限

**Files:**
- Modify: `factory/daemon/src/lib.rs`
- Modify: `docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md`（§6）

**Interfaces:**
- Consumes: 无。
- Produces（`lib.rs` 私有）：`const MAX_HEALTH_WAITERS: usize = 4;`；`FactoryService` 的字段 `health_waiters: Arc<AtomicUsize>`；`fn probe_health(gate: &Mutex<()>, waiters: &AtomicUsize, plugins: &[ToolPlugin]) -> FactoryResponse`。

- [ ] **Step 1: 写失败的测试**

在 `factory/daemon/src/lib.rs` 的 `mod tests` 里，紧跟 `health_probe_gate_serializes_probes_without_holding_the_service_lock` 之后加：

```rust
    /// 等待门闩的探测有上限：第 5 个立即得到 EAGAIN，放开门闩后前 4 个依次完成。
    #[test]
    fn a_fifth_health_probe_waiting_for_the_gate_is_refused() {
        let dir = std::env::temp_dir().join(format!("rongos-h3-health-waiters-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let svc = Arc::new(Mutex::new(mk_svc(&dir)));

        // 测试线程先占住门闩：之后进来的探测只能等。
        let (gate, waiters) = {
            let g = svc.lock().unwrap();
            (g.health_gate.clone(), g.health_waiters.clone())
        };
        let held = gate.lock().unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..MAX_HEALTH_WAITERS {
            let worker_svc = svc.clone();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let plugins = vec![http_plugin("kb-docs", "kb.docs", "read")];
                let _ = tx.send(complete_unlocked(&worker_svc, Deferred::Health(plugins)));
            });
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while waiters.load(Ordering::SeqCst) < MAX_HEALTH_WAITERS {
            assert!(std::time::Instant::now() < deadline, "4 个探测应在 5 秒内开始等待");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        // 第 5 个：立即 EAGAIN，不等门闩。放在线程里收，为的是没有上限时也不会卡死测试。
        let (tx5, rx5) = std::sync::mpsc::channel();
        let svc5 = svc.clone();
        let fifth = std::thread::spawn(move || {
            let plugins = vec![http_plugin("kb-docs", "kb.docs", "read")];
            let _ = tx5.send(complete_unlocked(&svc5, Deferred::Health(plugins)));
        });
        match rx5
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("第 5 个探测应立即被拒绝，而不是等门闩")
        {
            FactoryResponse::Err { code, .. } => assert_eq!(code, abi::EAGAIN),
            other => panic!("第 5 个探测应被拒绝，得到 {other:?}"),
        }
        assert_eq!(waiters.load(Ordering::SeqCst), MAX_HEALTH_WAITERS, "被拒绝的探测不得占等待名额");
        fifth.join().unwrap();

        drop(held);
        for _ in 0..MAX_HEALTH_WAITERS {
            match rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("放开门闩后探测必须完成")
            {
                FactoryResponse::ToolHealth(reports) => assert_eq!(reports.len(), 1),
                other => panic!("预期 ToolHealth，得到 {other:?}"),
            }
        }
        assert_eq!(waiters.load(Ordering::SeqCst), 0, "探测完成后等待名额应归零");
        let _ = std::fs::remove_dir_all(&dir);
    }
```

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline --lib a_fifth_health_probe`

Expected: FAIL，编译错误（`health_waiters` 字段与 `MAX_HEALTH_WAITERS` 不存在）。

- [ ] **Step 3: 写实现**

`factory/daemon/src/lib.rs` 的四处改动：

1. 导入行 `use std::sync::{Arc, Mutex, Weak};` 之后加：

```rust
use std::sync::atomic::{AtomicUsize, Ordering};
```

2. 在 `const WAIT_RETRY_CAP_MS: u64 = 5_000;` 之后加：

```rust
/// 同时等待健康探测门闩的探测数上限。超出立即返回 `EAGAIN`，不让健康探测占满监听器的连接名额。
const MAX_HEALTH_WAITERS: usize = 4;
```

3. `FactoryService` 的 `health_gate` 字段之后加：

```rust
    /// 正在等健康探测门闩的探测数。
    health_waiters: Arc<AtomicUsize>,
```

并在 `with_executor` 的 `Ok(Self { ... })` 里，`health_gate: Arc::new(Mutex::new(())),` 之后加：

```rust
            health_waiters: Arc::new(AtomicUsize::new(0)),
```

4. 在 `complete_unlocked` 之前加：

```rust
/// 门闩下的健康探测：等待名额有上限，超出立即返回 `EAGAIN`；拿到门闩后逐个探测。
/// 探测不碰服务状态，所以持门闩期间不会与服务锁形成环。
fn probe_health(gate: &Mutex<()>, waiters: &AtomicUsize, plugins: &[ToolPlugin]) -> FactoryResponse {
    if waiters.fetch_add(1, Ordering::SeqCst) >= MAX_HEALTH_WAITERS {
        waiters.fetch_sub(1, Ordering::SeqCst);
        return FactoryResponse::Err {
            code: abi::EAGAIN,
            message: format!("健康探测繁忙: 已有 {MAX_HEALTH_WAITERS} 个探测在等待"),
        };
    }
    let _gate = gate.lock().unwrap_or_else(|e| e.into_inner());
    waiters.fetch_sub(1, Ordering::SeqCst);
    FactoryResponse::ToolHealth(plugins.iter().map(ToolPlugin::health_check).collect())
}
```

把 `complete_unlocked` 的 `Deferred::Health(plugins)` 分支改为：

```rust
        Deferred::Health(plugins) => {
            // 门闩与等待计数只在短持服务锁时克隆；探测期间既不持服务锁，也只占门闩。
            let (gate, waiters) = {
                let g = svc.lock().unwrap();
                (g.health_gate.clone(), g.health_waiters.clone())
            };
            probe_health(&gate, &waiters, &plugins)
        }
```

把 `finish_locked` 的 `Deferred::Health(plugins)` 分支改为：

```rust
            Deferred::Health(plugins) => probe_health(&self.health_gate, &self.health_waiters, &plugins),
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline --lib health`

Expected: 两条门闩测试（`health_probe_gate_serializes_probes_without_holding_the_service_lock` 与 `a_fifth_health_probe_waiting_for_the_gate_is_refused`）通过，0 警告。

再跑一次全量：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: 全部通过，0 警告。

- [ ] **Step 5: 修订 H2 规格 §6**

`docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md` §6 里这一条：

```
- 健康探测不计入上限；同一时刻只允许一个健康探测在途（专用门闩，不占服务锁），并发探测不会同时拉起多个 stdio 探测进程。`mcp_http` 探测只校验 URL 格式，不发请求。
```

改为：

```
- 健康探测不计入上限；同一时刻只允许一个健康探测在途（专用门闩，不占服务锁），并发探测不会同时拉起多个 stdio 探测进程；同时等待门闩的探测最多 4 个，超出立即返回 `EAGAIN`。`mcp_http` 探测只校验 URL 格式，不发请求。
```

- [ ] **Step 6: 提交**

```bash
git add factory/daemon/src/lib.rs docs/superpowers/specs/2026-12-18-rongos-h2-tool-call-outside-lock-design.md
git commit -m "fix(factoryd): cap the health probes waiting for the gate"
```

---

### Task 4: UDS 接入循环的界限与真实进程回归

**Files:**
- Modify: `factory/daemon/src/main.rs`
- Create: `factory/daemon/tests/h3_connection_limits.rs`
- Create: `docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log`（门禁输出）

**Interfaces:**
- Consumes: Task 1 的 `factoryd::limits::{ConnSlots, DeadlineReader, MAX_UDS_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT}`；Task 2 的 HTTP 行为（408、满额关闭）；Task 3 的 `EAGAIN`。
- Produces: 门禁日志。

- [ ] **Step 1: 写失败的测试**

新建 `factory/daemon/tests/h3_connection_limits.rs`。它只用 TCP 与 UDS 套接字，macOS 与 Linux 都跑：

```rust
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
```

`assert_dropped` 用到 `set_read_timeout`：它在 `TcpStream` 与 `UnixStream` 上是各自固有的方法，泛型参数上取不到，所以签名是 `assert_dropped<S: Read + ReadTimeout>`，并在导入里加 `ReadTimeout`（`factoryd::limits` 的公开 trait）。

- [ ] **Step 2: 运行测试确认失败**

Run: `cargo test -p factoryd --offline --test h3_connection_limits`

Expected: 两条 UDS 测试失败（`a_silent_uds_client_is_disconnected` 在 15 秒读超时后 panic，`the_uds_loop_drops_connections_beyond_the_cap` 报"连接被保留"），两条 HTTP 测试通过。

- [ ] **Step 3: 写实现**

`factory/daemon/src/main.rs` 的两处改动：

1. 导入区加：

```rust
use factoryd::limits::{ConnSlots, DeadlineReader, MAX_UDS_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT};
```

2. 把 `for stream in listener.incoming() {` 起的整个循环体（到 `main` 的结束 `}` 之前）替换为：

```rust
    let slots = ConnSlots::new(MAX_UDS_CONNECTIONS);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let Some(slot) = slots.acquire() else {
            drop(s); // 满额：直接关闭，不起线程
            continue;
        };
        let svc = svc.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            let Some(caller) = peer_caller(&s) else {
                let _ = write_msg(
                    &mut s,
                    &FactoryResponse::Err {
                        code: abi::EPERM,
                        message: "无法取得对端身份".into(),
                    },
                );
                return;
            };
            let _ = s.set_write_timeout(Some(RESPONSE_WRITE_TIMEOUT));
            let Ok(req) = read_msg::<FactoryRequest>(&mut DeadlineReader::new(&mut s, REQUEST_READ_BUDGET)) else {
                return;
            };
            let resp = factoryd::handle_uds_unlocked(&svc, caller, req);
            let halted = svc.lock().unwrap().is_halted();
            let _ = write_msg(&mut s, &resp);
            if halted {
                eprintln!("factoryd: 持久化失败，停止服务");
                std::process::exit(1);
            }
        });
        if let Err(e) = spawned {
            eprintln!("factoryd: UDS 起线程失败: {e}");
        }
    }
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `cargo test -p factoryd --offline --test h3_connection_limits`

Expected: 4 passed，0 failed。

再跑一次全量：`cargo test -p factory-core -p factory-toolbus -p factoryd -p agent-worker --offline`

Expected: 全部通过，0 警告。

- [ ] **Step 5: 跑容器门禁并存档**

Run:

```bash
{ make test-cargo; echo "exit=$?"; } > docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log 2>&1
tail -n 5 docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log
```

Expected: 最后一行 `exit=0`；日志里 `h2_tool_call_real_process` 与 `h3_connection_limits` 的测试通过，`0 failed`。门禁红时先修再重跑，不改写历史日志。

- [ ] **Step 6: 提交**

```bash
git add factory/daemon/src/main.rs factory/daemon/tests/h3_connection_limits.rs docs/superpowers/audits/evidence/h3-fix-make-test-cargo-2026-12-18.log
git commit -m "fix(factoryd): bound UDS connections and prove both listeners"
```

---

## 完成定义

- 四个任务都提交在 `fix/h3-http-connection-limits`。
- 本机套件与容器门禁都是绿的，门禁日志已存档。
- 终审之后若改动代码树，必须重跑容器门禁并更新日志，再提交。
- 审计报告（§10.4 的 H3 行、§10.8 第 2 项、新增 H3 小节；残余风险含 H2 规格 §6 修订后的那句）与路线图状态行在终审通过后更新；它们不在本计划的任务里。
