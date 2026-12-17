//! 生产级 HTTP 门户与 REST 控制面服务（P4）：零外部依赖纯 std TcpListener
//! - GET  /                     -> 内嵌 Web 可视化门户与大盘（factory/web/index.html）
//! - GET  /healthz              -> 200 ok
//! - GET  /metrics              -> Prometheus 文本指标
//! - GET/POST /api/v1/...       -> 全部经 `handle_authenticated` 强制 RBAC 鉴权与审计落盘

use crate::{AuthenticatedRequest, FactoryRequest, FactoryResponse, FactoryService};
use factory_core::governance::ActorRole;
use factory_core::metrics::{EfficiencySnapshot, PricingRequest};
use factory_core::runtime::RuntimeClient;
use factory_core::space::Space;
use factory_toolbus::proxy::ToolExecutor;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const PORTAL_HTML: &str = include_str!("../../web/index.html");

fn parse_role(s: &str) -> ActorRole {
    match s.trim().to_ascii_lowercase().as_str() {
        "admin" => ActorRole::Admin,
        "architect" => ActorRole::Architect,
        "developer" => ActorRole::Developer,
        "ops" | "ops_engineer" => ActorRole::OpsEngineer,
        _ => ActorRole::EndUser,
    }
}

fn read_http(stream: &mut std::net::TcpStream) -> (String, String, String, ActorRole, String) {
    let mut buf = [0u8; 4096];
    let mut got = Vec::new();
    let mut hdr_end = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    hdr_end = Some(pos + 4);
                    break;
                }
                if got.len() > 64 * 1024 {
                    break;
                }
            }
        }
    }
    let Some(end) = hdr_end else {
        return (String::new(), String::new(), "anon".into(), ActorRole::EndUser, String::new());
    };
    let hdrs = String::from_utf8_lossy(&got[..end]).into_owned();
    let mut lines = hdrs.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    let mut cl: usize = 0;
    let mut actor = "http-anon".to_string();
    let mut role = ActorRole::EndUser;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                cl = v.trim().parse().unwrap_or(0).min(1024 * 1024);
            } else if k.eq_ignore_ascii_case("x-rongos-actor") {
                actor = v.trim().to_string();
            } else if k.eq_ignore_ascii_case("x-rongos-role") {
                role = parse_role(v);
            }
        }
    }
    while got.len() < end + cl {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let body = String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned();
    (method, path, actor, role, body)
}

fn write_http(stream: &mut std::net::TcpStream, status: &str, ctype: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn status_for_resp(resp: &FactoryResponse) -> &'static str {
    match resp {
        FactoryResponse::Err { code, .. } if *code == abi::EPERM => "403 Forbidden",
        FactoryResponse::Err { code, .. } if *code == abi::ESRCH => "404 Not Found",
        FactoryResponse::Err { .. } => "400 Bad Request",
        _ => "200 OK",
    }
}

/// P4: 完整 Web 门户 + 强制 RBAC REST API 服务
pub fn spawn_portal_server<R, E>(addr: String, svc: Arc<Mutex<FactoryService<R, E>>>)
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    std::thread::spawn(move || {
        let listener = match TcpListener::bind(&addr) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("factoryd: HTTP 门户绑定 {addr} 失败: {e}");
                return;
            }
        };
        eprintln!("factoryd: Web portal & REST API listening on http://{addr}");
        for stream in listener.incoming().flatten() {
            let svc = svc.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let (method, path, actor, actor_role, body) = read_http(&mut s);
                match (method.as_str(), path.as_str()) {
                    ("GET", "/") | ("GET", "/index.html") => {
                        write_http(&mut s, "200 OK", "text/html; charset=utf-8", PORTAL_HTML);
                        return;
                    }
                    ("GET", "/healthz") => {
                        write_http(&mut s, "200 OK", "text/plain; charset=utf-8", "ok\n");
                        return;
                    }
                    ("GET", "/metrics") => {
                        let text = svc.lock().unwrap().efficiency_snapshot().render_prometheus();
                        write_http(&mut s, "200 OK", "text/plain; version=0.0.4; charset=utf-8", &text);
                        return;
                    }
                    _ => {}
                }

                let req: Result<FactoryRequest, String> = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/efficiency") => Ok(FactoryRequest::EfficiencyReport),
                    ("GET", "/api/v1/spaces") => Ok(FactoryRequest::SpaceList),
                    ("POST", "/api/v1/spaces") => {
                        serde_json::from_str::<Space>(&body)
                            .map(FactoryRequest::SpaceCreate)
                            .map_err(|e| format!("Space JSON 非法: {e}"))
                    }
                    ("GET", "/api/v1/workflows") => Ok(FactoryRequest::WorkflowList),
                    ("POST", "/api/v1/workflows/approve") => {
                        serde_json::from_str::<serde_json::Value>(&body)
                            .map_err(|e| e.to_string())
                            .map(|v| FactoryRequest::WorkflowApproveGate {
                                id: v["id"].as_str().unwrap_or("").to_string(),
                                approver: v["approver"].as_str().unwrap_or(&actor).to_string(),
                            })
                    }
                    ("POST", "/api/v1/workflows/reject") => {
                        serde_json::from_str::<serde_json::Value>(&body)
                            .map_err(|e| e.to_string())
                            .map(|v| FactoryRequest::WorkflowRejectGate {
                                id: v["id"].as_str().unwrap_or("").to_string(),
                                reason: v["reason"].as_str().unwrap_or("rejected").to_string(),
                            })
                    }
                    ("GET", "/api/v1/tools") => Ok(FactoryRequest::ToolList),
                    ("GET", "/api/v1/tools/health") => Ok(FactoryRequest::ToolHealthCheck),
                    ("GET", "/api/v1/assets") => Ok(FactoryRequest::AssetSearch {
                        kind: None,
                        keyword: None,
                        verified_only: false,
                    }),
                    ("GET", "/api/v1/tickets") => Ok(FactoryRequest::TicketList),
                    ("POST", "/api/v1/price") => {
                        serde_json::from_str::<PricingRequest>(&body)
                            .map(FactoryRequest::PriceEstimate)
                            .map_err(|e| format!("PricingRequest JSON 非法: {e}"))
                    }
                    _ => {
                        write_http(&mut s, "404 Not Found", "application/json", "{\"error\":\"not found\"}");
                        return;
                    }
                };

                let resp = match req {
                    Ok(r) => svc.lock().unwrap().handle_authenticated(
                        None,
                        AuthenticatedRequest { actor, actor_role, request: r },
                    ),
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                let st = status_for_resp(&resp);
                let out = serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into());
                write_http(&mut s, st, "application/json", &out);
            });
        }
    });
}

/// 兼容旧版只读指标入口
pub fn spawn_http_server(
    addr: String,
    snapshot_fn: impl Fn() -> EfficiencySnapshot + Send + Sync + 'static,
) {
    let snapshot_fn = Arc::new(snapshot_fn);
    std::thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(&addr) else { return };
        for stream in listener.incoming().flatten() {
            let snap_fn = snapshot_fn.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let (_, path, _, _, _) = read_http(&mut s);
                match path.as_str() {
                    "/healthz" => write_http(&mut s, "200 OK", "text/plain; charset=utf-8", "ok\n"),
                    "/metrics" => write_http(
                        &mut s,
                        "200 OK",
                        "text/plain; version=0.0.4; charset=utf-8",
                        &snap_fn().render_prometheus(),
                    ),
                    "/api/v1/efficiency" => write_http(
                        &mut s,
                        "200 OK",
                        "application/json",
                        &serde_json::to_string_pretty(&snap_fn()).unwrap_or_else(|_| "{}".into()),
                    ),
                    _ => write_http(&mut s, "404 Not Found", "text/plain; charset=utf-8", "not found\n"),
                }
            });
        }
    });
}
