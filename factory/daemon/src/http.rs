//! 生产级 HTTP 门户与 REST 控制面服务（P4）：零外部依赖纯 std TcpListener
//! - GET  /                     -> 已启用 Portal Bundle 的 web 资源页面（未安装/禁用 404）
//! - GET  /healthz              -> 200 ok
//! - GET  /metrics              -> Prometheus 文本指标
//! - GET/POST /api/v1/...       -> 全部经 Bearer 令牌认证 + 强制 RBAC 鉴权与审计落盘
//!
//! 免令牌的只有门户页面与 `/healthz`；`/metrics` 与全部 `/api/v1/*` 都要 `Authorization: Bearer <令牌>`。

use crate::limits::{ConnSlots, DeadlineReader, MAX_HTTP_CONNECTIONS, REQUEST_READ_BUDGET, RESPONSE_WRITE_TIMEOUT};
use crate::{FactoryRequest, FactoryResponse, FactoryService};
use factory_core::metrics::PricingRequest;
use factory_core::runtime::RuntimeClient;
use factory_core::space::Space;
use factory_toolbus::proxy::ToolExecutor;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// 只接蓝图编辑和只读查询，编辑来源由入口决定。CLI 另可审阅修订差异。
pub fn parse_workbench(body: &str, canvas: bool) -> Result<FactoryRequest, String> {
    use factory_core::blueprint::BlueprintSource;
    use FactoryRequest::*;
    let invalid = || "工作台请求无效或操作未开放".to_owned();
    let wire: FactoryRequest = serde_json::from_str(body).map_err(|_| invalid())?;
    let raw: serde_json::Value = serde_json::from_str(body).map_err(|_| invalid())?;
    let (mut request, fields, expected) = match wire {
        BlueprintEdit { expected_seq, edit } => {
            let envelope = raw["BlueprintEdit"].as_object().ok_or_else(invalid)?;
            if envelope.len() != 2 { return Err(invalid()); }
            let inner = serde_json::from_value::<FactoryRequest>(edit).map_err(|_| invalid())?;
            if inner.blueprint_edit_id().is_none() { return Err(invalid()); }
            (inner, &envelope["edit"], Some(expected_seq))
        }
        other if other.blueprint_edit_id().is_none() => (other, &raw, None),
        _ => return Err("蓝图编辑须提供 BlueprintEdit.expected_seq，请重新读取草稿".into()),
    };
    match &mut request {
        BlueprintCreate { source, .. }
        | BlueprintNodeAdd { source, .. }
        | BlueprintNodeMove { source, .. }
        | BlueprintNodeRemove { source, .. }
        | BlueprintEdgeConnect { source, .. }
        | BlueprintEdgeRemove { source, .. } => {
            *source = if canvas { BlueprintSource::Canvas } else { BlueprintSource::Cli };
        }
        MarketListing | BlueprintList { .. } | BlueprintGet { .. } | BlueprintLock { .. }
        | BlueprintSave { .. } | BlueprintUndo { .. } | BlueprintReopen { .. }
        | BlueprintValidate { .. } | RolloutPlans { .. }
        | RolloutPlanView { .. } => {}
        BlueprintDiff { .. } if !canvas => {}
        _ => return Err(invalid()),
    }
    // 本入口拒绝 serde 默认忽略的未知字段，不改变既有 UDS、快照或 WAL 协议。
    let canonical = serde_json::to_value(&request).map_err(|_| invalid())?;
    if let Some((tag, fields)) = fields.as_object().and_then(|obj| obj.iter().next()) {
        if fields.as_object().ok_or_else(invalid)?.keys().any(|key| {
            key == "source" || canonical[tag].get(key).is_none()
        }) {
            return Err(invalid());
        }
    }
    Ok(match expected {
        Some(expected_seq) => BlueprintEdit { expected_seq, edit: canonical },
        None => request,
    })
}

const VALID_MODEL_ROUTES: &[&str] = &["remote-first", "remote-only", "local-first", "local-only"];
const VALID_TASK_MODELS: &[&str] = &["8b", "30b", "test", "none"];

pub fn parse_model_use(body: &str) -> Result<&'static str, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("模型切换 JSON 非法: {e}"))?;
    let id = v["id"]
        .as_str()
        .ok_or_else(|| "缺少字符串字段 id".to_string())?;
    VALID_TASK_MODELS
        .iter()
        .copied()
        .find(|m| *m == id)
        .ok_or_else(|| format!("非法模型档位 {id:?}（仅允许 8b/30b/test/none）"))
}

pub fn parse_model_upstream(body: &str) -> Result<(String, String, String), String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("上游配置 JSON 非法: {e}"))?;
    let provider = v["provider"].as_str().unwrap_or("").trim();
    if provider != "openai" && provider != "anthropic" {
        return Err(format!("非法 provider {provider:?}（仅允许 openai/anthropic）"));
    }
    let url = v["url"].as_str().unwrap_or("").trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) || url.contains(char::is_whitespace) {
        return Err(format!("非法上游地址 {url:?}"));
    }
    let model = v["model"].as_str().unwrap_or("").trim();
    if model.is_empty() || model.len() > 128 || model.contains(char::is_whitespace) {
        return Err(format!("非法模型名 {model:?}"));
    }
    Ok((provider.to_string(), url.to_string(), model.to_string()))
}

/// 解析并白名单校验模型路由设置请求体（绝不透传任意命令行参数）。
pub fn parse_model_route(body: &str) -> Result<&'static str, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("模型路由 JSON 非法: {e}"))?;
    let route = v["route"]
        .as_str()
        .ok_or_else(|| "缺少字符串字段 route".to_string())?;
    VALID_MODEL_ROUTES
        .iter()
        .copied()
        .find(|r| *r == route)
        .ok_or_else(|| format!("非法路由 {route:?}（仅允许 remote-first/remote-only/local-first/local-only）"))
}

pub fn rongos_model_bin() -> String {
    std::env::var("RONGOS_MODEL_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/bin/rongos-model".into())
}

/// 读 `rongos-model status` 与 `list`（不读密钥文件内容，绝不回显明文密钥）。
pub fn query_models_status() -> serde_json::Value {
    let bin = rongos_model_bin();
    let run = |arg: &str| {
        std::process::Command::new(&bin)
            .arg(arg)
            .output()
            .map(|o| {
                (
                    o.status.success(),
                    String::from_utf8_lossy(&o.stdout).trim().to_string(),
                    String::from_utf8_lossy(&o.stderr).trim().to_string(),
                )
            })
            .map_err(|e| e.to_string())
    };
    let candidates = gateway::models::list_candidates(&gateway::models::candidates_path())
        .unwrap_or_else(|_| gateway::models::default_store().candidates);
    match (run("status"), run("list")) {
        (Ok((ok_s, status, err_s)), Ok((ok_l, list, err_l))) => serde_json::json!({
            "available": ok_s && ok_l,
            "status_lines": status.lines().collect::<Vec<_>>(),
            "list_lines": list.lines().collect::<Vec<_>>(),
            "stderr": format!("{err_s} {err_l}").trim(),
            "candidates": candidates,
        }),
        (Err(e), _) | (_, Err(e)) => serde_json::json!({
            "available": false,
            "status_lines": [],
            "list_lines": [],
            "error": format!("无法调用 {bin}: {e}"),
            "candidates": candidates,
        }),
    }
}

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

// 浏览器 JSON.parse 只能精确还原 53 位整数。只转换新报表的越界整数，UDS 保留原始类型。
fn exact_integers(value: &mut serde_json::Value) {
    use serde_json::Value;
    const MAX: u64 = (1 << 53) - 1;
    match value {
        Value::Object(fields) => fields.values_mut().for_each(exact_integers),
        Value::Array(items) => items.iter_mut().for_each(exact_integers),
        Value::Number(n) if n.as_u64().is_some_and(|x| x > MAX)
            || n.as_i64().is_some_and(|x| x.unsigned_abs() > MAX) => *value = Value::String(n.to_string()),
        _ => {}
    }
}

fn write_http(stream: &mut std::net::TcpStream, status: &str, ctype: &str, body: &str) {
    write_http_with_headers(stream, status, ctype, &[], body);
}

fn write_http_with_headers(
    stream: &mut std::net::TcpStream,
    status: &str,
    ctype: &str,
    headers: &[(&str, &str)],
    body: &str,
) {
    let mut resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in headers {
        resp.push_str(name);
        resp.push_str(": ");
        resp.push_str(value);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    resp.push_str(body);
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

// 仅映射工单路由白名单。请求体不能选择其它 FactoryRequest 或认证主体。
fn parse_ticket_request(path: &str, body: &str) -> Result<FactoryRequest, String> {
    let variant = match path {
        "/api/v1/tickets/open" => "TicketOpen",
        "/api/v1/tickets/triage" => "TicketTriage",
        "/api/v1/tickets/resolve" => "TicketResolve",
        "/api/v1/tickets/close" => "TicketClose",
        "/api/v1/tickets/reject" => "TicketReject",
        "/api/v1/tickets/delegate" => "TicketDelegate",
        "/api/v1/tickets/history" => "TicketHistory",
        _ => return Err("不支持的工单操作".into()),
    };
    let fields: serde_json::Map<String, serde_json::Value> = serde_json::from_str(body)
        .map_err(|_| "工单请求须为 JSON 对象")?;
    if variant == "TicketDelegate" && !fields.contains_key("principal") {
        return Err("请指定受托人或显式传 null 撤销委托".into());
    }
    serde_json::from_value(serde_json::json!({(variant): fields})).map_err(|_| "工单请求参数不完整或无效".into())
}

/// 两个预算路由的请求体解析（纯函数）。`set = false` 是查询，`set = true` 是设池：
/// `token_budget` 缺失或不是非负整数时报错，不默认成 0（0 是"取消池"）。
fn parse_budget_request(body: &str, set: bool) -> Result<FactoryRequest, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("预算请求 JSON 非法: {e}"))?;
    let space_id = v["space_id"].as_str().unwrap_or("").to_string();
    if !set {
        return Ok(FactoryRequest::SpaceBudget { space_id });
    }
    let token_budget = v["token_budget"].as_u64().ok_or("token_budget 必须是非负整数")?;
    Ok(FactoryRequest::SpaceSetBudget { space_id, token_budget })
}

// 只接收条目标识。主体取自 Bearer，原文、验收条件与空间从不可变版本回查。
fn parse_requirement_confirm(body: &str) -> Result<FactoryRequest, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Confirmation {
        organization: String,
        set_id: String,
        rev: serde_json::Value,
        item_id: String,
    }
    let Confirmation { organization, set_id, rev, item_id } =
        serde_json::from_str(body).map_err(|_| "只接受组织、需求集、版本和单条需求编号")?;
    // 浏览器将超过安全整数范围的版本原样回传为十进制字符串。
    let rev = rev.as_u64().or_else(|| rev.as_str()?.parse::<u64>().ok())
        .filter(|rev| *rev > 0).ok_or("需求版本无效")?;
    Ok(FactoryRequest::RequirementItemConfirm { organization, set_id, rev, item_id })
}

/// 复核页只返回对照所需数据，避免携带专家报告、裁决记录等内部详情。
fn requirement_review(record: &factory_core::requirements::RequirementSetRecord) -> serde_json::Value {
    serde_json::json!({
        "organization": record.organization, "space_id": record.space_id,
        "set_id": record.set_id, "rev": record.rev, "source_id": record.source_id,
        "source_anchor": record.source_anchor, "source_text": record.source_text,
        "items": record.items, "frozen": record.is_frozen(),
    })
}

/// 09.1（6.12 P0）：`POST /api/v1/compliance/gjb5000b` 只接受登记证据定位符
/// （organization/space_id/object_type/artifact_digest），转入 `Gjb5000bPackage`
/// 派发（认证 + RBAC + 成员层 + 审计；六布尔由登记证据记录推导）。历史上接受调用方
/// `Gjb5000bEvidence` 布尔直接算分的契约已废止——布尔体（或字段缺失）显式 400 并
/// 指明替代契约，布尔→passed 的直通在 HTTP 上不可达。
fn parse_gjb5000b_package_body(body: &str) -> Result<FactoryRequest, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("JSON 非法: {e}"))?;
    // 布尔体显式拒绝：不解析、不评分、不下发任何 passed 判定
    let forged: Vec<&str> = [
        "req_reviewed",
        "design_reviewed",
        "tests_passed",
        "secret_scan_clean",
        "sbom_generated",
        "rollback_verified",
    ]
    .into_iter()
    .filter(|k| v.get(*k).is_some_and(|f| f.is_boolean()))
    .collect();
    if !forged.is_empty() {
        return Err(format!(
            "六布尔不能直接准出（GJB5000B 6.12）：提交的布尔字段 {forged:?} 已废止——准出判定只从登记证据记录推导。\
             请改用证据包契约 Gjb5000bPackage：提交 organization/space_id/object_type/artifact_digest 定位符，\
             证据须由真实工具经 EvidenceRegister 登记（工具身份/构建 ID/制品摘要/有效期/来源引用），\
             核查结论为技术资料齐备性核查，不授予合规认证"
        ));
    }
    let field = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(|f| f.as_str())
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "缺少字符串字段 {k}（证据包契约 Gjb5000bPackage：organization/space_id/object_type/artifact_digest\
                     ——准出由登记证据推导，不接受布尔字段）"
                )
            })
    };
    Ok(FactoryRequest::Gjb5000bPackage {
        organization: field("organization")?,
        space_id: field("space_id")?,
        object_type: field("object_type")?,
        artifact_digest: field("artifact_digest")?,
    })
}

/// 09.1（6.13）：`POST /api/v1/compliance/gjb438c` 须在受控（已授权）模板下导出——
/// 转入 `Gjb438cExportCreate` 派发（认证 + RBAC + 成员层 + 审计；core 校验模板存在
/// 且已授权，导出物带模板版本/正文/引用清单/可审计缺项清单）。历史上接受裸
/// `SrsInput` 直接生成骨架的契约已废止——缺模板标识的旧体显式 400 并指明替代契约。
fn parse_gjb438c_export_body(body: &str) -> Result<FactoryRequest, String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("JSON 非法: {e}"))?;
    let field = |k: &str| -> Result<String, String> {
        v.get(k)
            .and_then(|f| f.as_str())
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                format!(
                    "缺少字符串字段 {k}（受控导出契约 Gjb438cExportCreate：export_id/template_id/template_version\
                     /organization/space_id/object_type/artifact_digest + input，可选 references——\
                     裸 SrsInput 直接生成骨架的旧契约已废止，须在授权模板下导出）"
                )
            })
    };
    let input_value = v.get("input").ok_or_else(|| {
        "缺少对象字段 input（SrsInput）——裸 SrsInput 顶层契约已废止：受控导出须指明 export_id/template_id/\
         template_version 等字段并在授权模板下生成（doc438c 模板登记 + 授权）"
            .to_string()
    })?;
    let input: factory_core::compliance::SrsInput = serde_json::from_value(input_value.clone())
        .map_err(|e| format!("input（SrsInput）非法: {e}"))?;
    let references: Vec<String> = match v.get("references") {
        None => Vec::new(),
        Some(arr) => serde_json::from_value(arr.clone())
            .map_err(|e| format!("references 非法（字符串数组）: {e}"))?,
    };
    Ok(FactoryRequest::Gjb438cExportCreate {
        export_id: field("export_id")?,
        template_id: field("template_id")?,
        template_version: field("template_version")?,
        organization: field("organization")?,
        space_id: field("space_id")?,
        object_type: field("object_type")?,
        artifact_digest: field("artifact_digest")?,
        input,
        references,
    })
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
                match (method.as_str(), path.as_str()) {
                    ("GET", "/") | ("GET", "/index.html") => {
                        let (halted, page) = {
                            let guard = svc.lock().unwrap();
                            (guard.is_halted(), guard.portal_page().cloned())
                        };
                        if halted {
                            write_http(&mut s, "503 Service Unavailable", "text/plain; charset=utf-8", "halted\n");
                        } else if let Some(page) = page {
                            let version = page.version_header();
                            write_http_with_headers(
                                &mut s,
                                "200 OK",
                                "text/html; charset=utf-8",
                                &[("X-Rongos-Portal-Version", &version)],
                                &page.html,
                            );
                        } else {
                            write_http(
                                &mut s,
                                "404 Not Found",
                                "text/plain; charset=utf-8",
                                "portal page is not installed or enabled\n",
                            );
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
                        // 05.3 绩效指标与 EfficiencyReport 同一数据源、同一可见域口径。
                        // 本路由不经 begin_as，成员关系目录按请求重载（撤销水位推进、
                        // 目录不可用 fail-closed）必须在这里补上，不能绕过该强制点。
                        let text: Result<String, (u16, String)> =
                            match g.authenticate_http(authorization.as_deref()) {
                                Ok((actor, role)) => match g.reload_membership_scope(&actor, role, "metrics") {
                                    Ok(()) => g
                                        .scoped_efficiency(&actor, role)
                                        .map(|snapshot| snapshot.render_prometheus())
                                        .map_err(|msg| (abi::EINVAL, msg)),
                                    Err((code, msg)) => Err((code, msg)),
                                },
                                // 0 = 认证失败（未认证调用方）
                                Err(msg) => Err((0, msg)),
                            };
                        drop(g);
                        match text {
                            Ok(text) => {
                                write_http(&mut s, "200 OK", "text/plain; version=0.0.4; charset=utf-8", &text);
                            }
                            Err((code, msg)) => {
                                let halted = svc.lock().unwrap().is_halted();
                                let status = if halted {
                                    "503 Service Unavailable"
                                } else {
                                    match code {
                                        0 => "401 Unauthorized",
                                        abi::EPERM => "403 Forbidden",
                                        abi::EIO => "503 Service Unavailable",
                                        _ => "400 Bad Request",
                                    }
                                };
                                let body = serde_json::json!({ "error": msg }).to_string();
                                write_http(&mut s, status, "application/json", &body);
                            }
                        }
                        exit_if_halted(&svc);
                        return;
                    }
                    ("GET", "/api/v1/sbom") => {
                        // 05.3 SBOM 与目录读（AssetSearch/效率汇总）同一可见域口径。
                        // 本路由不经 begin_as，成员关系目录按请求重载（撤销水位推进、
                        // 目录不可用 fail-closed）必须在这里补上，不能绕过该强制点。
                        let doc: Result<factory_core::ontology::SbomDocument, (u16, String)> = {
                            let mut g = svc.lock().unwrap();
                            match g.authenticate_http(authorization.as_deref()) {
                                Ok((actor, role)) => match g.reload_membership_scope(&actor, role, "sbom") {
                                    Ok(()) => g
                                        .scoped_assets(&actor, role)
                                        .map_err(|msg| (abi::EINVAL, msg))
                                        .and_then(|assets| {
                                            factory_core::ontology::build_sbom("factory", &assets)
                                                .map_err(|msg| (abi::EINVAL, msg))
                                        }),
                                    Err((code, msg)) => Err((code, msg)),
                                },
                                // 0 = 认证失败（未认证调用方）
                                Err(msg) => Err((0, msg)),
                            }
                        };
                        match doc {
                            Ok(doc) => {
                                let payload = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into());
                                write_http(&mut s, "200 OK", "application/json", &payload);
                            }
                            Err((code, msg)) => {
                                let halted = svc.lock().unwrap().is_halted();
                                let status = if halted {
                                    "503 Service Unavailable"
                                } else {
                                    match code {
                                        0 => "401 Unauthorized",
                                        abi::EPERM => "403 Forbidden",
                                        abi::EIO => "503 Service Unavailable",
                                        _ => "400 Bad Request",
                                    }
                                };
                                let body = serde_json::json!({ "error": msg }).to_string();
                                write_http(&mut s, status, "application/json", &body);
                            }
                        }
                        exit_if_halted(&svc);
                        return;
                    }
                    ("GET", "/api/v1/req-specialists") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        if let Err(msg) = auth_res {
                            let halted = svc.lock().unwrap().is_halted();
                            let err_body = serde_json::json!({ "error": msg }).to_string();
                            write_http(
                                &mut s,
                                if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                "application/json",
                                &err_body,
                            );
                            exit_if_halted(&svc);
                            return;
                        }
                        use factory_core::compliance::{req_specialist_profile, ReqSpecialist};
                        let profiles = [
                            req_specialist_profile(ReqSpecialist::Governance),
                            req_specialist_profile(ReqSpecialist::Doc),
                            req_specialist_profile(ReqSpecialist::Planner),
                        ];
                        let payload = serde_json::to_string_pretty(&serde_json::json!({ "specialists": profiles }))
                            .unwrap_or_else(|_| "{}".into());
                        write_http(&mut s, "200 OK", "application/json", &payload);
                        return;
                    }
                    ("POST", "/api/v1/compliance/desensitize") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        if let Err(msg) = auth_res {
                            let halted = svc.lock().unwrap().is_halted();
                            let err_body = serde_json::json!({ "error": msg }).to_string();
                            write_http(
                                &mut s,
                                if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                "application/json",
                                &err_body,
                            );
                            exit_if_halted(&svc);
                            return;
                        }
                        match serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| v["text"].as_str().map(str::to_string))
                        {
                            Some(text) => {
                                let hits = factory_core::compliance::desensitize_check(&text);
                                let payload = serde_json::to_string_pretty(&serde_json::json!({
                                    "clean": hits.is_empty(),
                                    "hits": hits,
                                }))
                                .unwrap_or_else(|_| "{}".into());
                                write_http(&mut s, "200 OK", "application/json", &payload);
                            }
                            None => write_http(
                                &mut s,
                                "400 Bad Request",
                                "application/json",
                                "{\"Err\":{\"code\":22,\"message\":\"缺少字符串字段 text\"}}",
                            ),
                        }
                        return;
                    }
                    // 09.1（6.12/6.13）：compliance/gjb438c 与 compliance/gjb5000b 不再
                    // 各自裸处理——统一转入下方 `FactoryRequest` 派发（认证 + RBAC +
                    // 成员层 + 审计），由 parse_gjb438c_export_body / parse_gjb5000b_package_body
                    // 解析证据化契约（布尔体与裸 SrsInput 显式拒绝）。
                    ("GET", "/api/v1/models/status") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        if let Err(msg) = auth_res {
                            let halted = svc.lock().unwrap().is_halted();
                            let err_body = serde_json::json!({ "error": msg }).to_string();
                            write_http(
                                &mut s,
                                if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                "application/json",
                                &err_body,
                            );
                            exit_if_halted(&svc);
                            return;
                        }
                        let payload = serde_json::to_string_pretty(&query_models_status()).unwrap_or_else(|_| "{}".into());
                        write_http(&mut s, "200 OK", "application/json", &payload);
                        return;
                    }
                    ("POST", "/api/v1/models/use") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        let role = match auth_res {
                            Ok((_actor, role)) => role,
                            Err(msg) => {
                                let halted = svc.lock().unwrap().is_halted();
                                let err_body = serde_json::json!({ "error": msg }).to_string();
                                write_http(
                                    &mut s,
                                    if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                    "application/json",
                                    &err_body,
                                );
                                exit_if_halted(&svc);
                                return;
                            }
                        };
                        if role != factory_core::governance::ActorRole::Admin {
                            write_http(
                                &mut s,
                                "403 Forbidden",
                                "application/json",
                                "{\"Err\":{\"code\":1,\"message\":\"仅 Admin 可切换任务模型\"}}",
                            );
                            return;
                        }
                        let id = match parse_model_use(&body) {
                            Ok(i) => i,
                            Err(msg) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EINVAL, "message": msg } }).to_string();
                                write_http(&mut s, "400 Bad Request", "application/json", &err_body);
                                return;
                            }
                        };
                        let bin = rongos_model_bin();
                        let arg = if id == "none" { "--none" } else { id };
                        match std::process::Command::new(&bin).args(["use", arg]).output() {
                            Ok(o) => {
                                let code = o.status.code().unwrap_or(-1);
                                let ok = o.status.success() || code == 5;
                                let payload = serde_json::json!({
                                    "ok": ok,
                                    "id": id,
                                    "exit_code": code,
                                    "stdout": String::from_utf8_lossy(&o.stdout).trim(),
                                    "stderr": String::from_utf8_lossy(&o.stderr).trim(),
                                })
                                .to_string();
                                write_http(&mut s, if ok { "200 OK" } else { "500 Internal Server Error" }, "application/json", &payload);
                            }
                            Err(e) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EIO, "message": format!("无法调用 {bin}: {e}") } }).to_string();
                                write_http(&mut s, "503 Service Unavailable", "application/json", &err_body);
                            }
                        }
                        return;
                    }
                    ("POST", "/api/v1/models/upstream") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        let role = match auth_res {
                            Ok((_actor, role)) => role,
                            Err(msg) => {
                                let halted = svc.lock().unwrap().is_halted();
                                let err_body = serde_json::json!({ "error": msg }).to_string();
                                write_http(
                                    &mut s,
                                    if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                    "application/json",
                                    &err_body,
                                );
                                exit_if_halted(&svc);
                                return;
                            }
                        };
                        if role != factory_core::governance::ActorRole::Admin {
                            write_http(
                                &mut s,
                                "403 Forbidden",
                                "application/json",
                                "{\"Err\":{\"code\":1,\"message\":\"仅 Admin 可配置外网上游\"}}",
                            );
                            return;
                        }
                        let (provider, url, model) = match parse_model_upstream(&body) {
                            Ok(t) => t,
                            Err(msg) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EINVAL, "message": msg } }).to_string();
                                write_http(&mut s, "400 Bad Request", "application/json", &err_body);
                                return;
                            }
                        };
                        let bin = rongos_model_bin();
                        match std::process::Command::new(&bin)
                            .args(["upstream", "set", "--provider", &provider, "--url", &url, "--model", &model])
                            .output()
                        {
                            Ok(o) => {
                                let code = o.status.code().unwrap_or(-1);
                                let ok = o.status.success() || code == 5;
                                let payload = serde_json::json!({
                                    "ok": ok,
                                    "provider": provider,
                                    "url": url,
                                    "model": model,
                                    "exit_code": code,
                                    "stdout": String::from_utf8_lossy(&o.stdout).trim(),
                                    "stderr": String::from_utf8_lossy(&o.stderr).trim(),
                                })
                                .to_string();
                                write_http(&mut s, if ok { "200 OK" } else { "500 Internal Server Error" }, "application/json", &payload);
                            }
                            Err(e) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EIO, "message": format!("无法调用 {bin}: {e}") } }).to_string();
                                write_http(&mut s, "503 Service Unavailable", "application/json", &err_body);
                            }
                        }
                        return;
                    }
                    ("POST", "/api/v1/models/route") => {
                        let auth_res = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        let role = match auth_res {
                            Ok((_actor, role)) => role,
                            Err(msg) => {
                                let halted = svc.lock().unwrap().is_halted();
                                let err_body = serde_json::json!({ "error": msg }).to_string();
                                write_http(
                                    &mut s,
                                    if halted { "503 Service Unavailable" } else { "401 Unauthorized" },
                                    "application/json",
                                    &err_body,
                                );
                                exit_if_halted(&svc);
                                return;
                            }
                        };
                        if role != factory_core::governance::ActorRole::Admin {
                            write_http(
                                &mut s,
                                "403 Forbidden",
                                "application/json",
                                "{\"Err\":{\"code\":1,\"message\":\"仅 Admin 可修改模型路由\"}}",
                            );
                            return;
                        }
                        let route = match parse_model_route(&body) {
                            Ok(r) => r,
                            Err(msg) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EINVAL, "message": msg } }).to_string();
                                write_http(&mut s, "400 Bad Request", "application/json", &err_body);
                                return;
                            }
                        };
                        let bin = rongos_model_bin();
                        match std::process::Command::new(&bin).args(["route", route]).output() {
                            Ok(o) => {
                                let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
                                let stderr = String::from_utf8_lossy(&o.stderr).trim().to_string();
                                let code = o.status.code().unwrap_or(-1);
                                let ok = o.status.success() || code == 5;
                                let payload = serde_json::json!({
                                    "ok": ok,
                                    "route": route,
                                    "exit_code": code,
                                    "stdout": stdout,
                                    "stderr": stderr,
                                })
                                .to_string();
                                write_http(
                                    &mut s,
                                    if ok { "200 OK" } else { "500 Internal Server Error" },
                                    "application/json",
                                    &payload,
                                );
                            }
                            Err(e) => {
                                let err_body = serde_json::json!({ "Err": { "code": abi::EIO, "message": format!("无法调用 {bin}: {e}") } }).to_string();
                                write_http(&mut s, "503 Service Unavailable", "application/json", &err_body);
                            }
                        }
                        return;
                    }
                    _ => {}
                }

                let req: Result<FactoryRequest, String> = match (method.as_str(), path.as_str()) {
                    ("POST", "/api/v1/workbench") => parse_workbench(&body, true),
                    ("GET", "/api/v1/requirements") => Ok(FactoryRequest::RequirementReviewList),
                    ("POST", "/api/v1/requirements/confirm") => parse_requirement_confirm(&body),
                    ("POST", "/api/v1/knowledge/list") => serde_json::from_str(&body)
                        .map(FactoryRequest::KnowledgeList).map_err(|_| "知识范围无效".into()),
                    ("POST", "/api/v1/knowledge/history") => serde_json::from_str(&body)
                        .map(FactoryRequest::KnowledgeHistory).map_err(|_| "工单查询无效".into()),
                    ("POST", "/api/v1/knowledge/change") => serde_json::from_str(&body)
                        .map(FactoryRequest::KnowledgeChange).map_err(|_| "知识变更无效".into()),
                    ("GET", "/api/v1/operations") => Ok(FactoryRequest::OperationsReport(Default::default())),
                    ("POST", "/api/v1/operations/query") => serde_json::from_str(&body)
                        .map(FactoryRequest::OperationsReport)
                        .map_err(|_| "运营查询参数无效".into()),
                    ("GET", "/api/v1/efficiency") => Ok(FactoryRequest::EfficiencyReport),
                    ("GET", "/api/v1/countersigns") => Ok(FactoryRequest::CountersignList),
                    ("GET", "/api/v1/spaces") => Ok(FactoryRequest::SpaceList),
                    ("POST", "/api/v1/spaces") => {
                        serde_json::from_str::<Space>(&body)
                            .map(FactoryRequest::SpaceCreate)
                            .map_err(|e| format!("Space JSON 非法: {e}"))
                    }
                    ("POST", "/api/v1/spaces/budget") => parse_budget_request(&body, false),
                    ("POST", "/api/v1/spaces/budget/set") => parse_budget_request(&body, true),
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
                    ("POST", p) if p.starts_with("/api/v1/tickets/") => parse_ticket_request(p, &body),
                    ("POST", "/api/v1/price") => {
                        serde_json::from_str::<PricingRequest>(&body)
                            .map(FactoryRequest::PriceEstimate)
                            .map_err(|e| format!("PricingRequest JSON 非法: {e}"))
                    }
                    // 09.1（6.12 P0）：5000B 摘要走证据包派发——六布尔直通在 HTTP 不可达
                    ("POST", "/api/v1/compliance/gjb5000b") => parse_gjb5000b_package_body(&body),
                    // 09.1（6.13）：438C 须在受控（已授权）模板下导出，转 Gjb438cExportCreate
                    ("POST", "/api/v1/compliance/gjb438c") => parse_gjb438c_export_body(&body),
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

                let private = path.starts_with("/api/v1/tickets") || path.starts_with("/api/v1/knowledge/") || path == "/api/v1/workbench";
                let mut actions = None;
                let result = match req {
                    Ok(r @ FactoryRequest::KnowledgeList(_)) => {
                        let mut g = svc.lock().unwrap();
                        g.authenticate_http(authorization.as_deref()).map(|(actor, role)| {
                            let pending = g.begin_as(&actor, role, r);
                            let resp = g.finish_locked(pending);
                            if let FactoryResponse::KnowledgeVersions(rows) = &resp {
                                actions = Some(crate::knowledge::actions(rows, &actor, role));
                            }
                            resp
                        })
                    }
                    Ok(r) => crate::handle_http_unlocked(&svc, authorization.as_deref(), r),
                    Err(message) if path == "/api/v1/requirements/confirm" => {
                        let mut g = svc.lock().unwrap();
                        g.authenticate_http(authorization.as_deref()).map(|(actor, role)| {
                            g.reject_with_audit(&actor, role, factory_core::governance::Action::RequirementItemConfirm,
                                "requirement:confirm".into(), message)
                        })
                    }
                    Err(message) if path == "/api/v1/operations/query" || private => {
                        // 解析失败也只认证一次，释放服务锁后再处理审计失败或写响应。
                        let auth = svc.lock().unwrap().authenticate_http(authorization.as_deref());
                        auth.map(|_| FactoryResponse::Err { code: abi::EINVAL, message })
                    }
                    Err(message) => Ok(FactoryResponse::Err { code: abi::EINVAL, message }),
                };
                let resp = match result {
                    Ok(resp) => resp,
                    Err(msg) => {
                        let halted = svc.lock().unwrap().is_halted();
                        let status = if halted { "503 Service Unavailable" } else { "401 Unauthorized" };
                        let body = serde_json::json!({ "error": msg }).to_string();
                        write_http(&mut s, status, "application/json", &body);
                        exit_if_halted(&svc);
                        return;
                    }
                };
                let st = status_for_resp(&resp);
                let review = matches!(path.as_str(), "/api/v1/requirements" | "/api/v1/requirements/confirm");
                let out = if review || matches!(&resp, FactoryResponse::Operations(_)) || private {
                    let mut value = match &resp {
                        FactoryResponse::Requirements(rows) => serde_json::json!({
                            "Requirements": rows.iter().map(requirement_review).collect::<Vec<_>>()
                        }),
                        FactoryResponse::Requirement(row) => serde_json::json!({"Requirement": requirement_review(row)}),
                        _ => serde_json::to_value(&resp).expect("可序列化的响应"),
                    };
                    if let Some(actions) = actions { value["KnowledgeActions"] = actions; }
                    exact_integers(&mut value);
                    value.to_string()
                } else {
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into())
                };
                if review || private {
                    write_http_with_headers(&mut s, st, "application/json", &[("Cache-Control", "no-store")], &out);
                } else {
                    write_http(&mut s, st, "application/json", &out);
                }
                exit_if_halted(&svc);
            });
            if let Err(e) = spawned {
                eprintln!("factoryd: HTTP 门户起线程失败: {e}");
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_loopback, parse_budget_request, parse_model_route, parse_model_upstream, parse_model_use, read_http, status_for_resp, ReadError};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    #[test]
    fn model_route_is_strictly_allowlisted() {
        for r in ["remote-first", "remote-only", "local-first", "local-only"] {
            assert_eq!(parse_model_route(&format!(r#"{{"route":"{r}"}}"#)).unwrap(), r);
        }
        for bad in [
            r#"{"route":"local-only;id"}"#,
            r#"{"route":"auto"}"#,
            r#"{}"#,
            r#"not-json"#,
        ] {
            assert!(parse_model_route(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_model_use(r#"{"id":"8b"}"#).unwrap(), "8b");
        assert_eq!(parse_model_use(r#"{"id":"none"}"#).unwrap(), "none");
        assert!(parse_model_use(r#"{"id":"8b;rm"}"#).is_err());
        let (p, u, m) = parse_model_upstream(
            r#"{"provider":"openai","url":"https://api.deepseek.com/v1/chat/completions","model":"deepseek-chat"}"#,
        )
        .unwrap();
        assert_eq!((p.as_str(), u.as_str(), m.as_str()), ("openai", "https://api.deepseek.com/v1/chat/completions", "deepseek-chat"));
        assert!(parse_model_upstream(r#"{"provider":"evil","url":"https://x","model":"m"}"#).is_err());
        assert!(parse_model_upstream(r#"{"provider":"openai","url":"file:///etc/passwd","model":"m"}"#).is_err());
    }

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
    fn budget_routes_parse_their_bodies() {
        use crate::FactoryRequest;
        match parse_budget_request(r#"{"space_id":"dept-x"}"#, false) {
            Ok(FactoryRequest::SpaceBudget { space_id }) => assert_eq!(space_id, "dept-x"),
            other => panic!("{other:?}"),
        }
        match parse_budget_request(r#"{"space_id":"dept-x","token_budget":50000}"#, true) {
            Ok(FactoryRequest::SpaceSetBudget { space_id, token_budget }) => {
                assert_eq!(space_id, "dept-x");
                assert_eq!(token_budget, 50_000);
            }
            other => panic!("{other:?}"),
        }
        // 缺 token_budget、负数、小数、坏 JSON 都报错；不默认成 0（0 是"取消池"）
        for body in [
            r#"{"space_id":"dept-x"}"#,
            r#"{"space_id":"dept-x","token_budget":-1}"#,
            r#"{"space_id":"dept-x","token_budget":1.5}"#,
            "not json",
        ] {
            assert!(parse_budget_request(body, true).is_err(), "{body}");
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

    /// 09.1（6.12 P0）：`POST /api/v1/compliance/gjb5000b` 请求体解析——布尔体（含
    /// 混入单个布尔）显式拒绝并指明证据包契约；定位符缺失报缺字段；完整定位符转
    /// `Gjb5000bPackage`。
    #[test]
    fn gjb5000b_body_rejects_booleans_and_accepts_evidence_locators() {
        use crate::FactoryRequest;
        let forged = super::parse_gjb5000b_package_body(
            r#"{"req_reviewed":true,"design_reviewed":true,"tests_passed":true,"secret_scan_clean":true,"sbom_generated":true,"rollback_verified":true}"#,
        );
        let msg = forged.err().expect("布尔体必须被拒绝");
        assert!(msg.contains("六布尔不能直接准出"), "{msg}");
        assert!(msg.contains("Gjb5000bPackage") && msg.contains("EvidenceRegister"), "{msg}");
        // 混入单个布尔同样拒绝（哪怕定位符齐全）
        assert!(
            super::parse_gjb5000b_package_body(r#"{"organization":"alpha","req_reviewed":true}"#).is_err(),
            "混入布尔必须拒绝"
        );
        // 定位符缺失 → 显式缺字段错误（不默认、不静默）
        let missing = super::parse_gjb5000b_package_body(r#"{"organization":"alpha"}"#)
            .err()
            .expect("缺字段必须报错");
        assert!(missing.contains("space_id") && missing.contains("登记证据推导"), "{missing}");
        // 完整定位符 → 证据包请求（布尔不出现在请求里）
        match super::parse_gjb5000b_package_body(
            r#"{"organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"digest-A"}"#,
        ) {
            Ok(FactoryRequest::Gjb5000bPackage { organization, space_id, object_type, artifact_digest }) => {
                assert_eq!(
                    (
                        organization.as_str(),
                        space_id.as_str(),
                        object_type.as_str(),
                        artifact_digest.as_str()
                    ),
                    ("alpha", "proj-a", "srs", "digest-A")
                );
            }
            other => panic!("{other:?}"),
        }
    }

    /// 09.1（6.13）：`POST /api/v1/compliance/gjb438c` 请求体解析——裸 `SrsInput`
    /// （旧契约）与缺字段体显式拒绝并指明受控导出契约；完整契约转
    /// `Gjb438cExportCreate`（references 缺省为空数组）。
    #[test]
    fn gjb438c_body_requires_authorized_template_contract() {
        use crate::FactoryRequest;
        let bare = super::parse_gjb438c_export_body(
            r#"{"work_item_id":"req-a-0001","space_id":"proj-a","title":"边缘网关","description":"支持离线推理","interfaces":["sensor.read@1"],"acceptance_criteria":["断网冷启成功"]}"#,
        )
        .err()
        .expect("裸 SrsInput 必须被拒绝");
        assert!(bare.contains("授权模板") && bare.contains("export_id"), "{bare}");
        assert!(bare.contains("template_id"), "{bare}");
        let no_input = super::parse_gjb438c_export_body(
            r#"{"export_id":"e","template_id":"tpl","template_version":"1","organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"d"}"#,
        )
        .err()
        .expect("缺 input 必须报错");
        assert!(no_input.contains("input"), "{no_input}");
        match super::parse_gjb438c_export_body(
            r#"{"export_id":"exp-1","template_id":"tpl-srs","template_version":"2.0","organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"digest-D","input":{"work_item_id":"req-a-0001","space_id":"proj-a","title":"边缘网关","description":"支持离线推理","interfaces":["sensor.read@1"],"acceptance_criteria":["断网冷启成功"]}}"#,
        ) {
            Ok(FactoryRequest::Gjb438cExportCreate {
                export_id,
                template_id,
                template_version,
                organization,
                space_id,
                object_type,
                artifact_digest,
                input,
                references,
            }) => {
                assert_eq!(
                    (
                        export_id.as_str(),
                        template_id.as_str(),
                        template_version.as_str(),
                        organization.as_str(),
                        space_id.as_str(),
                        object_type.as_str(),
                        artifact_digest.as_str()
                    ),
                    ("exp-1", "tpl-srs", "2.0", "alpha", "proj-a", "srs", "digest-D")
                );
                assert_eq!(input.work_item_id, "req-a-0001");
                assert_eq!(input.interfaces, vec!["sensor.read@1".to_string()]);
                assert!(references.is_empty(), "references 缺省为空数组");
            }
            other => panic!("{other:?}"),
        }
        // references 显式给出时透传
        match super::parse_gjb438c_export_body(
            r#"{"export_id":"exp-2","template_id":"tpl-srs","template_version":"2.0","organization":"alpha","space_id":"proj-a","object_type":"srs","artifact_digest":"digest-D","references":["req-a-0002","ev-1"],"input":{"work_item_id":"req-a-0002","space_id":"proj-a","title":"t","description":"d"}}"#,
        ) {
            Ok(FactoryRequest::Gjb438cExportCreate { references, .. }) => {
                assert_eq!(references, vec!["req-a-0002".to_string(), "ev-1".to_string()]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn portal_page_uses_bearer_token_and_escapes_api_data() {
        let mut fixture = String::from(
            "<!doctype html><html><body><input type=\"password\"><script>fetch('/api/v1/spaces',{headers:{'Authorization':'Bearer '+t}});\n",
        );
        let escaped = [
            "s.id", "s.kind", "s.parent_id || '-'", "s.quota.tokens",
            "w.id", "w.space_id", "w.line", "w.current_stage", "JSON.stringify(w.status)",
            "t.slot", "t.id", "t.detail",
            "k.id", "k.space_id", "k.title", "JSON.stringify(k.status)",
        ];
        for v in escaped {
            fixture.push_str(&format!("out += `<p>${{esc({v})}}</p>`;\n"));
        }
        fixture.push_str("</script></body></html>");

        let root = std::env::temp_dir().join(format!(
            "rongos-http-portal-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bundle_dir = root.join("portal.app");
        let contents = bundle_dir.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::create_dir_all(contents.join("Resources")).unwrap();
        let executable = contents.join("MacOS/portal");
        std::fs::write(&executable, b"#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&executable).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&executable, permissions).unwrap();
        }
        std::fs::write(contents.join("Resources/index.html"), &fixture).unwrap();
        let arch = std::env::consts::ARCH;
        std::fs::write(
            contents.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.portal</string>
<key>CFBundleName</key><string>Portal</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>{arch}</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/portal</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSWebResources</key><array><string>Contents/Resources/index.html</string></array>
</dict></plist>"#
            ),
        )
        .unwrap();

        let bundle = rongos_app::Bundle::open(&bundle_dir).unwrap();
        let verified = bundle.verify(arch).unwrap();
        let enabled = factory_toolbus::apps::EnabledApp {
            id: verified.manifest.id.clone(),
            version: verified.manifest.version.clone(),
            architecture: arch.into(),
            digest: bundle.content_digest().unwrap(),
            bundle_path: verified.root,
            manifest: verified.manifest,
        };
        let page = crate::apps::portal_page(&[enabled]).unwrap().expect("应解析 Portal 页面");
        let html = page.html;
        assert_eq!(html, fixture, "页面必须来自 bundle 内真实文件");
        assert!(html.contains("type=\"password\""), "应有令牌输入框");
        assert!(html.contains("'Authorization'"), "应发送 Authorization 头");
        assert!(!html.contains("X-Rongos-Role"));
        assert!(!html.contains("X-Rongos-Actor"));
        assert!(!html.contains("localStorage"), "令牌不得写入本地存储");
        for v in escaped {
            assert!(html.contains(&format!("${{esc({v})}}")), "{v} 未转义");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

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
}
