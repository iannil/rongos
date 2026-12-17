//! 生产级 HTTP 门户与 REST 控制面服务（P4）：零外部依赖纯 std TcpListener
//! - GET  /                     -> 内嵌 Web 可视化门户与大盘（factory/web/index.html）
//! - GET  /healthz              -> 200 ok
//! - GET  /metrics              -> Prometheus 文本指标
//! - GET/POST /api/v1/...       -> 全部经 Bearer 令牌认证 + 强制 RBAC 鉴权与审计落盘
//!
//! 免令牌的只有门户页面与 `/healthz`；`/metrics` 与全部 `/api/v1/*` 都要 `Authorization: Bearer <令牌>`。

use crate::{FactoryRequest, FactoryResponse, FactoryService};
use factory_core::metrics::PricingRequest;
use factory_core::runtime::RuntimeClient;
use factory_core::space::Space;
use factory_toolbus::proxy::ToolExecutor;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

const PORTAL_HTML: &str = include_str!("../../web/index.html");

fn read_http(stream: &mut std::net::TcpStream) -> (String, String, Option<String>, String) {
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
        return (String::new(), String::new(), None, String::new());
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
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let body = String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned();
    (method, path, authorization, body)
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
        FactoryResponse::Err { code, .. } if *code == abi::EIO => "503 Service Unavailable",
        FactoryResponse::Err { code, .. } if *code == abi::EPERM => "403 Forbidden",
        FactoryResponse::Err { code, .. } if *code == abi::EAGAIN => "409 Conflict",
        FactoryResponse::Err { code, .. } if *code == abi::ESRCH => "404 Not Found",
        FactoryResponse::Err { .. } => "400 Bad Request",
        _ => "200 OK",
    }
}

/// 停机后结束进程：HTTP 线程已经把 503 应答写回客户端。
fn exit_if_halted<R: RuntimeClient + 'static, E: ToolExecutor + 'static>(
    svc: &Arc<Mutex<FactoryService<R, E>>>,
) {
    if svc.lock().unwrap().is_halted() {
        eprintln!("factoryd: 持久化失败，停止服务");
        std::process::exit(1);
    }
}

/// 只有 loopback 地址允许明文 HTTP；其他地址需要显式放行并前置 TLS 代理。
pub fn is_loopback(addr: &str) -> bool {
    let Some((host, _port)) = addr.rsplit_once(':') else {
        return false;
    };
    let host = host.trim_matches(['[', ']']);
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// P4: 完整 Web 门户 + 强制 RBAC REST API 服务。
/// 启动前同步校验：非 loopback 地址需显式放行，令牌表不能为空，端口必须可绑定。
pub fn spawn_portal_server<R, E>(
    addr: String,
    svc: Arc<Mutex<FactoryService<R, E>>>,
) -> Result<(), String>
where
    R: RuntimeClient + 'static,
    E: ToolExecutor + 'static,
{
    if !is_loopback(&addr) && std::env::var("RONGOS_FACTORY_HTTP_PUBLIC").as_deref() != Ok("1") {
        return Err(format!(
            "拒绝在非 loopback 地址 {addr} 启动明文 HTTP；如确需远程访问，请前置 TLS 代理并设置 RONGOS_FACTORY_HTTP_PUBLIC=1"
        ));
    }
    if svc.lock().unwrap().tokens.is_empty() {
        return Err("令牌表为空，拒绝启动 HTTP（配置 RONGOS_FACTORY_TOKENS）".into());
    }
    let listener = TcpListener::bind(&addr)
        .map_err(|e| format!("HTTP 门户绑定 {addr} 失败: {e}"))?;
    if !is_loopback(&addr) {
        eprintln!("factoryd: 警告：HTTP 明文监听在 {addr}，令牌将以明文传输");
    }
    eprintln!("factoryd: Web portal & REST API listening on http://{addr}");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let svc = svc.clone();
            std::thread::spawn(move || {
                let mut s = stream;
                let (method, path, authorization, body) = read_http(&mut s);
                match (method.as_str(), path.as_str()) {
                    ("GET", "/") | ("GET", "/index.html") => {
                        let halted = svc.lock().unwrap().is_halted();
                        if halted {
                            write_http(&mut s, "503 Service Unavailable", "text/plain; charset=utf-8", "halted\n");
                        } else {
                            write_http(&mut s, "200 OK", "text/html; charset=utf-8", PORTAL_HTML);
                        }
                        exit_if_halted(&svc);
                        return;
                    }
                    ("GET", "/healthz") => {
                        let halted = svc.lock().unwrap().is_halted();
                        if halted {
                            write_http(&mut s, "503 Service Unavailable", "text/plain; charset=utf-8", "halted\n");
                        } else {
                            write_http(&mut s, "200 OK", "text/plain; charset=utf-8", "ok\n");
                        }
                        exit_if_halted(&svc);
                        return;
                    }
                    ("GET", "/metrics") => {
                        let mut g = svc.lock().unwrap();
                        let text = match g.authenticate_http(authorization.as_deref()) {
                            Ok(_) => Some(g.efficiency_snapshot().render_prometheus()),
                            Err(msg) => {
                                let halted = g.is_halted();
                                let body = serde_json::json!({ "error": msg }).to_string();
                                drop(g);
                                if halted {
                                    write_http(&mut s, "503 Service Unavailable", "application/json", &body);
                                } else {
                                    write_http(&mut s, "401 Unauthorized", "application/json", &body);
                                }
                                exit_if_halted(&svc);
                                return;
                            }
                        };
                        drop(g);
                        if let Some(text) = text {
                            write_http(&mut s, "200 OK", "text/plain; version=0.0.4; charset=utf-8", &text);
                        }
                        exit_if_halted(&svc);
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
                        let halted = svc.lock().unwrap().is_halted();
                        if halted {
                            write_http(&mut s, "503 Service Unavailable", "application/json", "{\"error\":\"halted\"}");
                        } else {
                            write_http(&mut s, "404 Not Found", "application/json", "{\"error\":\"not found\"}");
                        }
                        exit_if_halted(&svc);
                        return;
                    }
                };

                let resp = match req {
                    Ok(r) => {
                        let mut g = svc.lock().unwrap();
                        match g.handle_http(authorization.as_deref(), r) {
                            Ok(resp) => resp,
                            Err(msg) => {
                                // 认证失败时审计可能写失败并停机：已停机回 503，写完响应后退出。
                                let halted = g.is_halted();
                                let body = serde_json::json!({ "error": msg }).to_string();
                                drop(g);
                                if halted {
                                    write_http(&mut s, "503 Service Unavailable", "application/json", &body);
                                    exit_if_halted(&svc);
                                } else {
                                    write_http(&mut s, "401 Unauthorized", "application/json", &body);
                                }
                                return;
                            }
                        }
                    }
                    Err(msg) => FactoryResponse::Err { code: abi::EINVAL, message: msg },
                };
                let st = status_for_resp(&resp);
                let out = serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into());
                write_http(&mut s, st, "application/json", &out);
                exit_if_halted(&svc);
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_loopback, status_for_resp, PORTAL_HTML};

    #[test]
    fn loopback_addresses_are_recognised() {
        for a in ["127.0.0.1:9108", "127.0.0.2:9108", "[::1]:9108", "localhost:9108"] {
            assert!(is_loopback(a), "{a}");
        }
        for a in ["0.0.0.0:9108", "10.0.0.5:9108", "[::]:9108", "example.com:80", "9108"] {
            assert!(!is_loopback(a), "{a}");
        }
    }

    #[test]
    fn busy_errors_map_to_conflict() {
        use crate::FactoryResponse;
        let err = |code| FactoryResponse::Err { code, message: "x".into() };
        assert_eq!(status_for_resp(&err(abi::EAGAIN)), "409 Conflict");
        assert_eq!(status_for_resp(&err(abi::EPERM)), "403 Forbidden");
        assert_eq!(status_for_resp(&err(abi::ESRCH)), "404 Not Found");
        assert_eq!(status_for_resp(&err(abi::EINVAL)), "400 Bad Request");
        assert_eq!(status_for_resp(&err(abi::EIO)), "503 Service Unavailable");
        assert_eq!(status_for_resp(&FactoryResponse::Ok), "200 OK");
    }

    #[test]
    fn portal_page_uses_bearer_token_and_escapes_api_data() {
        assert!(PORTAL_HTML.contains("type=\"password\""), "应有令牌输入框");
        assert!(PORTAL_HTML.contains("'Authorization'"), "应发送 Authorization 头");
        assert!(!PORTAL_HTML.contains("X-Rongos-Role"));
        assert!(!PORTAL_HTML.contains("X-Rongos-Actor"));
        assert!(!PORTAL_HTML.contains("localStorage"), "令牌不得写入本地存储");
        for v in [
            "s.id", "s.kind", "s.parent_id || '-'", "s.quota.tokens",
            "w.id", "w.space_id", "w.line", "w.current_stage", "JSON.stringify(w.status)",
            "t.slot", "t.id", "t.detail",
            "k.id", "k.space_id", "k.title", "JSON.stringify(k.status)",
        ] {
            assert!(PORTAL_HTML.contains(&format!("${{esc({v})}}")), "{v} 未转义");
        }
    }
}
