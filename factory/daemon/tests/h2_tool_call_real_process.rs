//! H2 真实进程回归（Linux）：真实 factoryd 在途执行一个慢 mcp_http 工具调用时，
//! HTTP 门户的 /healthz 仍能在 1 秒内应答。
//! 宿主上不执行任何命令：插件是 mcp_http，指向测试进程内自己起的慢端点。
#![cfg(target_os = "linux")]

use abi::{AgentInfo, AgentState, Request, Response};
use factory_core::governance::ActorRole;
use factory_core::roles::RoleKind;
use factory_core::space::{Space, SpaceKind};
use factory_toolbus::{ToolProxyRequest, ToolProxyResponse};
use factoryd::auth::TokenStore;
use factoryd::{FactoryRequest, FactoryResponse};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const PLUGIN_TOML: &str = r#"id = "kb-docs"
name = "kb-docs"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:__PORT__/"

[[methods]]
name = "read"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;

/// 测试内的慢 mcp_http 端点：按 MCP 会话分流，握手立刻应答；收到 tools/call 后通知测试线程，
/// 延迟 2 秒再回 JSON-RPC 结果。
struct SlowEndpoint {
    port: u16,
    received: mpsc::Receiver<()>,
}

fn start_slow_endpoint() -> SlowEndpoint {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let tx = tx.clone();
            std::thread::spawn(move || {
                // 读完请求头与请求体（按 Content-Length）
                let mut reader = BufReader::new(s.try_clone().unwrap());
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_length];
                if reader.read_exact(&mut body).is_err() {
                    return;
                }
                let req: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
                let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
                let id = req.get("id").cloned().unwrap_or(serde_json::Value::Null);
                let (status, payload) = match method {
                    "initialize" => (
                        "200 OK",
                        format!(
                            r#"{{"jsonrpc":"2.0","id":{id},"result":{{"protocolVersion":"2025-03-26","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"slow-endpoint","version":"0.1.0"}}}}}}"#
                        ),
                    ),
                    "notifications/initialized" => ("202 Accepted", String::new()),
                    "tools/call" => {
                        let _ = tx.send(());
                        std::thread::sleep(Duration::from_secs(2));
                        ("200 OK", format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"ok":true}}}}"#))
                    }
                    _ => ("404 Not Found", String::new()),
                };
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    )
                    .as_bytes(),
                );
                let _ = s.flush();
            });
        }
    });
    SlowEndpoint { port, received: rx }
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h2-proc-{name}-{}", std::process::id()));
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

/// `metrics_addr` 非空时同时拉起 HTTP 门户（`RONGOS_FACTORY_METRICS_ADDR`）；为空时不启动。
fn spawn_factoryd_with(dir: &Path, metrics_addr: Option<&str>) -> Child {
    let uid = unsafe { libc::geteuid() };
    if uid != 0 {
        // 非 root：登记当前 uid 为 admin；root 时 uid 0 自带 Admin，不需要表。
        std::fs::write(
            dir.join("actors.toml"),
            format!("[[actor]]\nuid = {uid}\nname = \"h2-test\"\nrole = \"admin\"\n"),
        )
        .unwrap();
    }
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
        .env_remove("RONGOS_FACTORY_SOCK_GROUP")
        .env_remove("RONGOS_WORKER_BUNDLE");
    match metrics_addr {
        Some(addr) => cmd.env("RONGOS_FACTORY_METRICS_ADDR", addr),
        None => cmd.env_remove("RONGOS_FACTORY_METRICS_ADDR"),
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("拉起 factoryd")
}

/// 绑定 127.0.0.1:0 取一个空闲端口后立即释放。
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// HTTP 门户在 UDS 套接字之后才绑定：连不上就重试到超时。
fn connect_http(port: u16) -> std::net::TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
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

/// 测试内的 agentd 替身：只实现 factoryd 用到的请求，状态全在内存。
fn start_stub_agentd(sock: &Path) {
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock).expect("绑定 agentd 替身");
    let next_aid = Arc::new(AtomicU32::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let next_aid = next_aid.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<Request>(&mut s) else { return };
                let resp = match req {
                    Request::Spawn(_) => Response::Spawned(next_aid.fetch_add(1, Ordering::SeqCst) + 1),
                    Request::List => Response::List(vec![]),
                    Request::Info { aid } => Response::Info(AgentInfo {
                        aid,
                        parent: 0,
                        name: format!("stub-{aid}"),
                        state: AgentState::Running,
                        quota: abi::Quota::unspecified(),
                        pid: None,
                        exit: None,
                        labels: BTreeMap::new(),
                    }),
                    Request::Logs { .. } => Response::Logs(String::new()),
                    Request::Wait { .. } => Response::Err {
                        code: abi::ESRCH,
                        message: "stub: 本测试不派发工单，没有等待".into(),
                    },
                    _ => Response::Ok,
                };
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
}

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

#[test]
fn healthz_answers_while_a_tool_call_is_in_flight() {
    let dir = tmp("real");
    let endpoint = start_slow_endpoint();
    let plugin = PLUGIN_TOML.replace("__PORT__", &endpoint.port.to_string());
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), plugin).unwrap();
    start_stub_agentd(&dir.join("agentd.sock"));

    let mut store = TokenStore::empty();
    store.insert("h2-real-token", "h2-test".into(), ActorRole::Admin).unwrap();
    store.save(&dir.join("tokens.toml")).unwrap();

    let port = free_port();
    let mut child = spawn_factoryd_with(&dir, Some(&format!("127.0.0.1:{port}")));
    wait_ready(&dir);

    assert!(matches!(call(&dir, FactoryRequest::SpaceCreate(space("dept-1"))), FactoryResponse::Ok));
    let ws = dir.join("workspaces").join("wf");
    match call(
        &dir,
        FactoryRequest::DispatchTask {
            space_id: "dept-1".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "h2".into(),
            extra_quota: None,
            line: None,
        },
    ) {
        FactoryResponse::Dispatched { aid, resolved_tools, .. } => {
            assert_eq!(aid, 1);
            assert!(resolved_tools.iter().any(|t| t.starts_with("kb.docs@")), "{resolved_tools:?}");
        }
        other => panic!("派发失败: {other:?}"),
    }

    // 对端 pid 防伪：把测试进程自己的 pid 写成 aid 1 的属主
    std::fs::write(
        dir.join("proc").join("1"),
        format!("aid=1\nparent=0\npid={}\n", std::process::id()),
    )
    .unwrap();

    let worker = {
        let dir = dir.clone();
        std::thread::spawn(move || {
            call(
                &dir,
                FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
                    aid: 1,
                    slot: "kb.docs".into(),
                    method: "read".into(),
                    arguments: serde_json::json!({}),
                }),
            )
        })
    };

    endpoint
        .received
        .recv_timeout(Duration::from_secs(10))
        .expect("慢端点应在 10 秒内收到工具调用");

    let start = Instant::now();
    let mut s = connect_http(port);
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let elapsed = start.elapsed();
    assert!(resp.contains("200 OK"), "/healthz 应答异常: {resp}");
    assert!(elapsed < Duration::from_secs(1), "工具调用在途时 /healthz 被阻塞了 {elapsed:?}");

    match worker.join().unwrap() {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => {
            assert_eq!(output, serde_json::json!({ "ok": true }));
        }
        other => panic!("工具调用应成功: {other:?}"),
    }

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let allowed = audit
        .lines()
        .filter(|l| l.contains("\"kind\":\"tool_proxy\"") && l.contains("\"allowed\":true"))
        .count();
    assert_eq!(allowed, 1, "应有一条放行的工具审计: {audit}");

    let _ = child.kill();
    let _ = child.wait();
}
