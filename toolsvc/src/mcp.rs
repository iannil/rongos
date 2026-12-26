//! MCP JSON-RPC 会话层：`initialize` 建会话，其余请求都要带有效的会话号。

use crate::http::Response;
use crate::App;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

pub const SERVER_NAME: &str = "rongos-toolsvc";
pub const SERVER_VERSION: &str = "0.3.0";
/// 本服务只说这一个 MCP 协议版本。
pub const PROTOCOL_VERSION: &str = "2025-03-26";
/// 同时存活的会话数上限。
pub const MAX_SESSIONS: usize = 64;
/// 会话闲置超过这么久就过期。
pub const SESSION_TTL: Duration = Duration::from_secs(60);

/// 工具对外的描述。
#[derive(Clone, Debug, PartialEq)]
pub struct ToolSpec {
    pub name: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
}

/// 一个可以被模型调用的工具。
pub trait Tool: Send + Sync {
    fn spec(&self) -> ToolSpec;
    /// 成功返回要放进 content 的 JSON；失败返回给模型看的错误文字。
    fn call(&self, arguments: &Value) -> Result<Value, String>;
}

/// 会话表按凭据与主体隔离。会话不缓存可读范围。
pub struct SessionStore {
    sessions: Mutex<HashMap<(String, String), Instant>>,
    ttl: Duration,
    cap: usize,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::with_limits(SESSION_TTL, MAX_SESSIONS)
    }

    pub fn with_limits(ttl: Duration, cap: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            ttl,
            cap,
        }
    }

    /// 先清过期，仍满则 `Err("too many sessions")`。
    pub fn create(&self, now: Instant) -> Result<String, String> {
        self.create_for("", now)
    }

    fn create_for(&self, scope: &str, now: Instant) -> Result<String, String> {
        let mut sessions = self.lock();
        sessions.retain(|_, last| !is_expired(*last, now, self.ttl));
        if sessions.len() >= self.cap {
            return Err("too many sessions".to_string());
        }
        let id = random_id()?;
        sessions.insert((scope.into(), id.clone()), now);
        Ok(id)
    }

    /// 存在且未过期：刷新并返回 true。过期或不存在返回 false，过期的顺手删掉。
    pub fn touch(&self, id: &str, now: Instant) -> bool {
        self.touch_for("", id, now)
    }

    fn touch_for(&self, scope: &str, id: &str, now: Instant) -> bool {
        let key = (scope.into(), id.into());
        let mut sessions = self.lock();
        let alive = sessions
            .get(&key)
            .is_some_and(|last| !is_expired(*last, now, self.ttl));
        if alive {
            sessions.insert(key, now);
        } else {
            sessions.remove(&key);
        }
        alive
    }

    pub fn remove(&self, id: &str) -> bool {
        self.remove_for("", id)
    }

    fn remove_for(&self, scope: &str, id: &str) -> bool {
        self.lock().remove(&(scope.into(), id.into())).is_some()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// 互斥锁中毒时照常取用：会话表本身不会因为一次 panic 而不可用。
    fn lock(&self) -> MutexGuard<'_, HashMap<(String, String), Instant>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn is_expired(last: Instant, now: Instant, ttl: Duration) -> bool {
    now.saturating_duration_since(last) >= ttl
}

/// 为每个会话或回执独立生成 16 字节随机标识。
pub(crate) fn random_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("urandom unavailable: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn rpc_result(status: u16, id: Value, result: Value) -> Response {
    Response::json(
        status,
        &json!({ "jsonrpc": "2.0", "id": id, "result": result }),
    )
}

fn rpc_error(status: u16, id: Value, code: i64, message: &str) -> Response {
    Response::json(
        status,
        &json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": code, "message": message }
        }),
    )
}

const NO_VALID_SESSION: &str = "Bad Request: no valid session ID";

/// 处理一次 POST /mcp。`session` 是请求头 Mcp-Session-Id 的值。
pub fn handle_post(app: &App, session: Option<&str>, body: &[u8], now: Instant) -> Response {
    scoped_post(app, "", session, body, now)
}

pub(crate) fn scoped_post(app: &App, scope: &str, session: Option<&str>, body: &[u8], now: Instant) -> Response {
    let value: Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return rpc_error(400, Value::Null, -32700, "Parse error"),
    };
    let Some(obj) = value.as_object() else {
        return match value.as_array() {
            Some(_) => rpc_error(400, Value::Null, -32600, "Invalid Request"),
            None => rpc_error(400, Value::Null, -32700, "Parse error"),
        };
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return rpc_error(200, id.unwrap_or(Value::Null), -32600, "Invalid Request");
    };
    let params = obj.get("params");

    match id {
        // 通知：不产生结果，只要求会话有效
        None => {
            if has_valid_session(app, scope, session, now) {
                Response::empty(202)
            } else {
                rpc_error(400, Value::Null, -32000, NO_VALID_SESSION)
            }
        }
        Some(id) if method == "initialize" => initialize(app, scope, id, params, now),
        Some(id) => {
            if !has_valid_session(app, scope, session, now) {
                return rpc_error(400, id, -32000, NO_VALID_SESSION);
            }
            if method == "rongos/kb_revision" {
                if let Some(catalog) = &app.catalog {
                    // 终结式确认。先消费该主体的会话，确认之后客户端无需 DELETE。
                    if !session.is_some_and(|sid| app.sessions.remove_for(scope, sid)) {
                        return rpc_error(400, id, -32000, NO_VALID_SESSION);
                    }
                    return match catalog.confirm_revision(scope) {
                        Ok(revision) => rpc_result(200, id, json!({"index_revision":revision})),
                        Err(_) => rpc_error(200, id, -32001, "controlled knowledge unavailable"),
                    };
                }
            }
            dispatch(app, scope, id, method, params)
        }
    }
}

/// 处理一次 DELETE /mcp：结束会话。
pub fn handle_delete(app: &App, session: Option<&str>) -> Response {
    scoped_delete(app, "", session)
}

pub(crate) fn scoped_delete(app: &App, scope: &str, session: Option<&str>) -> Response {
    let Some(id) = session else {
        return Response::json(400, &json!({ "error": "bad_request" }));
    };
    if app.sessions.remove_for(scope, id) {
        Response::empty(204)
    } else {
        Response::json(404, &json!({ "error": "not_found" }))
    }
}

fn has_valid_session(app: &App, scope: &str, session: Option<&str>, now: Instant) -> bool {
    session.is_some_and(|id| app.sessions.touch_for(scope, id, now))
}

fn initialize(app: &App, scope: &str, id: Value, params: Option<&Value>, now: Instant) -> Response {
    let version = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    if version != Some(PROTOCOL_VERSION) {
        return rpc_error(200, id, -32602, "Unsupported protocol version");
    }
    match app.sessions.create_for(scope, now) {
        Err(e) => rpc_error(503, id, -32000, &e),
        Ok(session_id) => {
            let mut resp = rpc_result(
                200,
                id,
                json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": SERVER_NAME, "version": SERVER_VERSION }
                }),
            );
            resp.headers
                .push(("Mcp-Session-Id".to_string(), session_id));
            resp
        }
    }
}

fn dispatch(app: &App, scope: &str, id: Value, method: &str, params: Option<&Value>) -> Response {
    match method {
        "ping" => rpc_result(200, id, json!({})),
        "tools/list" => {
            let tools: Vec<Value> = app
                .tools
                .iter()
                .filter(|_| app.catalog.is_none())
                .map(|tool| tool.spec())
                .chain(app.catalog.iter().map(|_| crate::kb::search_spec()))
                .map(|spec| {
                    json!({
                        "name": spec.name,
                        "description": spec.description,
                        "inputSchema": spec.input_schema
                    })
                })
                .collect();
            rpc_result(200, id, json!({ "tools": tools }))
        }
        "tools/call" => call_tool(app, scope, id, params),
        _ => rpc_error(200, id, -32601, &format!("Method not found: {method}")),
    }
}

fn call_tool(app: &App, scope: &str, id: Value, params: Option<&Value>) -> Response {
    let name = params.and_then(|p| p.get("name"));
    let empty = json!({});
    let arguments = match params.and_then(|p| p.get("arguments")) {
        None => &empty,
        Some(v) if v.is_object() => v,
        Some(_) => return rpc_error(200, id, -32602, "Invalid arguments"),
    };

    let outcome = if let Some(catalog) = &app.catalog {
        if name.and_then(Value::as_str) != Some("kb_search") {
            return rpc_error(200, id, -32602, "Unknown tool");
        }
        match catalog.search(scope, arguments) {
            Ok(payload) => Ok(payload),
            Err(e) => {
                if let Some(item) = e.1 {
                    return rpc_result(200, id, json!({"isError":true,
                        "content":[{"type":"text","text":e.0}],"_meta":{"discarded":item}}));
                }
                Err(e.0.to_string())
            }
        }
    } else {
        let tool = name
            .and_then(Value::as_str)
            .and_then(|wanted| app.tools.iter().find(|tool| tool.spec().name == wanted));
        let Some(tool) = tool else {
            let shown = match name {
                Some(Value::String(s)) => s.clone(),
                Some(other) => other.to_string(),
                None => "null".to_string(),
            };
            return rpc_error(200, id, -32602, &format!("Unknown tool: {shown}"));
        };
        tool.call(arguments)
    };
    let result = match outcome {
        Ok(payload) => {
            let text = serde_json::to_string(&payload).unwrap_or_else(|_| "null".to_string());
            json!({ "content": [ { "type": "text", "text": text } ], "isError": false })
        }
        Err(message) => {
            json!({ "content": [ { "type": "text", "text": message } ], "isError": true })
        }
    };
    rpc_result(200, id, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubTool {
        name: &'static str,
        description: &'static str,
        fail: bool,
    }

    impl Tool for StubTool {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: self.name,
                description: self.description,
                input_schema: json!({ "type": "object" }),
            }
        }

        fn call(&self, arguments: &Value) -> Result<Value, String> {
            if self.fail {
                return Err("boom".to_string());
            }
            Ok(json!({ "echo": arguments }))
        }
    }

    fn app() -> App {
        App::new("tok".to_string())
    }

    fn rpc(id: i64, method: &str, params: Value) -> Value {
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
    }

    fn initialize_request() -> Value {
        rpc(1, "initialize", json!({ "protocolVersion": PROTOCOL_VERSION }))
    }

    fn post(app: &App, session: Option<&str>, body: &Value) -> Response {
        let body = serde_json::to_vec(body).expect("请求体可序列化");
        handle_post(app, session, &body, Instant::now())
    }

    fn post_raw(app: &App, session: Option<&str>, body: &[u8]) -> Response {
        handle_post(app, session, body, Instant::now())
    }

    fn header<'r>(resp: &'r Response, name: &str) -> Option<&'r str> {
        resp.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_json(resp: &Response) -> Value {
        serde_json::from_slice(&resp.body).expect("响应体是 JSON")
    }

    /// 走一次 initialize，拿到会话号。
    fn open_session(app: &App) -> String {
        let resp = post(app, None, &initialize_request());
        assert_eq!(resp.status, 200);
        header(&resp, "mcp-session-id")
            .expect("initialize 应带会话号")
            .to_string()
    }

    fn no_valid_session(id: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": NO_VALID_SESSION }
        })
    }

    #[test]
    fn initialize_returns_session_and_server_info() {
        let app = app();
        let resp = post(&app, None, &initialize_request());
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": "rongos-toolsvc", "version": "0.3.0" }
                }
            })
        );
        let session = header(&resp, "Mcp-Session-Id").expect("响应头应带会话号");
        assert_eq!(session.len(), 32);
        assert!(session.bytes().all(|b| b.is_ascii_hexdigit()), "{session}");
        assert_eq!(app.sessions.len(), 1);
    }

    #[test]
    fn requests_without_session_are_400() {
        let app = app();
        let resp = post(&app, None, &rpc(2, "tools/list", json!({})));
        assert_eq!(resp.status, 400);
        assert_eq!(body_json(&resp), no_valid_session(json!(2)));

        // 通知也一样
        let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
        let resp = post(&app, None, &notification);
        assert_eq!(resp.status, 400);
        assert_eq!(body_json(&resp), no_valid_session(Value::Null));
    }

    #[test]
    fn unknown_session_is_400() {
        let app = app();
        open_session(&app);
        let resp = post(&app, Some("0123456789abcdef0123456789abcdef"), &rpc(2, "tools/list", json!({})));
        assert_eq!(resp.status, 400);
        assert_eq!(body_json(&resp), no_valid_session(json!(2)));
        assert_eq!(app.sessions.len(), 1, "别人的会话不受影响");
    }

    #[test]
    fn tools_list_matches_registered_specs() {
        // 没注册工具时列表为空
        let bare = app();
        let session = open_session(&bare);
        let resp = post(&bare, Some(&session), &rpc(2, "tools/list", json!({})));
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({ "jsonrpc": "2.0", "id": 2, "result": { "tools": [] } })
        );

        // 注册两个工具：顺序与 app.tools 一致
        let app = app()
            .with_tool(Box::new(StubTool { name: "alpha", description: "甲", fail: false }))
            .with_tool(Box::new(StubTool { name: "beta", description: "乙", fail: false }));
        let session = open_session(&app);
        let resp = post(&app, Some(&session), &rpc(2, "tools/list", json!({})));
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "tools": [
                        { "name": "alpha", "description": "甲", "inputSchema": { "type": "object" } },
                        { "name": "beta", "description": "乙", "inputSchema": { "type": "object" } }
                    ]
                }
            })
        );
    }

    #[test]
    fn tools_call_unknown_tool_is_32602() {
        let app = app().with_tool(Box::new(StubTool { name: "alpha", description: "甲", fail: false }));
        let session = open_session(&app);
        let resp = post(
            &app,
            Some(&session),
            &rpc(2, "tools/call", json!({ "name": "nope", "arguments": {} })),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "error": { "code": -32602, "message": "Unknown tool: nope" }
            })
        );
    }

    #[test]
    fn tools_call_tool_error_is_is_error_result() {
        let app = app().with_tool(Box::new(StubTool { name: "alpha", description: "甲", fail: true }));
        let session = open_session(&app);
        let resp = post(
            &app,
            Some(&session),
            &rpc(2, "tools/call", json!({ "name": "alpha", "arguments": { "x": 1 } })),
        );
        // 工具自己的错误不是协议错误：HTTP 仍是 200，靠 isError 表达
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [ { "type": "text", "text": "boom" } ],
                    "isError": true
                }
            })
        );
    }

    #[test]
    fn unknown_method_is_32601() {
        let app = app();
        let session = open_session(&app);
        let resp = post(&app, Some(&session), &rpc(2, "frobnicate", json!({})));
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "error": { "code": -32601, "message": "Method not found: frobnicate" }
            })
        );
    }

    #[test]
    fn invalid_json_is_parse_error_400() {
        let app = app();
        let resp = post_raw(&app, None, b"{\"jsonrpc\":");
        assert_eq!(resp.status, 400);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            })
        );
    }

    #[test]
    fn delete_removes_session_then_404() {
        let app = app();
        let session = open_session(&app);

        let resp = handle_delete(&app, Some(&session));
        assert_eq!(resp.status, 204);
        assert!(resp.body.is_empty(), "204 不带响应体");
        assert_eq!(app.sessions.len(), 0);

        let resp = handle_delete(&app, Some(&session));
        assert_eq!(resp.status, 404);
        assert_eq!(body_json(&resp), json!({ "error": "not_found" }));

        // 压根没带会话号
        let resp = handle_delete(&app, None);
        assert_eq!(resp.status, 400);
        assert_eq!(body_json(&resp), json!({ "error": "bad_request" }));
    }

    #[test]
    fn batch_request_is_invalid_request_400() {
        let app = app();
        let resp = post_raw(&app, None, br#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#);
        assert_eq!(resp.status, 400);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32600, "message": "Invalid Request" }
            })
        );
        assert_eq!(app.sessions.len(), 0, "批量请求不建会话");
    }

    #[test]
    fn scalar_body_is_parse_error_400() {
        let app = app();
        let resp = post_raw(&app, None, b"42");
        assert_eq!(resp.status, 400);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": "Parse error" }
            })
        );
    }

    #[test]
    fn unsupported_protocol_version_is_32602() {
        let app = app();
        let resp = post(
            &app,
            None,
            &rpc(1, "initialize", json!({ "protocolVersion": "2024-11-05" })),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": { "code": -32602, "message": "Unsupported protocol version" }
            })
        );
        assert!(header(&resp, "Mcp-Session-Id").is_none(), "版本不对就不发会话号");
        assert_eq!(app.sessions.len(), 0, "版本不对就不建会话");
    }

    #[test]
    fn full_session_store_is_503() {
        // 容量为 1 的会话表：第二次 initialize 拿不到会话
        let app = App {
            token: "tok".to_string(),
            tools: Vec::new(),
            catalog: None,
            sessions: SessionStore::with_limits(SESSION_TTL, 1),
        };
        open_session(&app);
        let resp = post(&app, None, &initialize_request());
        assert_eq!(resp.status, 503);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "error": { "code": -32000, "message": "too many sessions" }
            })
        );
        assert_eq!(app.sessions.len(), 1, "已有的会话不受影响");
    }

    #[test]
    fn ping_with_valid_session_returns_empty_result() {
        let app = app();
        let session = open_session(&app);
        let resp = post(&app, Some(&session), &rpc(2, "ping", json!({})));
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({ "jsonrpc": "2.0", "id": 2, "result": {} })
        );
    }

    #[test]
    fn tools_call_success_returns_text_content() {
        let app = app().with_tool(Box::new(StubTool {
            name: "alpha",
            description: "甲",
            fail: false,
        }));
        let session = open_session(&app);
        let arguments = json!({ "x": 1 });
        let resp = post(
            &app,
            Some(&session),
            &rpc(2, "tools/call", json!({ "name": "alpha", "arguments": arguments })),
        );
        assert_eq!(resp.status, 200);
        let body = body_json(&resp);
        assert_eq!(body["jsonrpc"], json!("2.0"));
        assert_eq!(body["id"], json!(2));
        let result = &body["result"];
        assert_eq!(result["content"][0]["type"], json!("text"));
        let text = result["content"][0]["text"]
            .as_str()
            .expect("content[0].text 应是字符串");
        // 载荷的紧凑 JSON：没有多余空白，反序列化后等于工具返回的载荷
        assert_eq!(text, r#"{"echo":{"x":1}}"#);
        let payload: Value = serde_json::from_str(text).expect("text 应是 JSON");
        assert_eq!(payload, json!({ "echo": arguments }));
        assert_eq!(result["isError"], json!(false));
    }

    #[test]
    fn tools_call_non_object_arguments_is_32602() {
        let app = app().with_tool(Box::new(StubTool {
            name: "alpha",
            description: "甲",
            fail: false,
        }));
        let session = open_session(&app);
        let resp = post(
            &app,
            Some(&session),
            &rpc(2, "tools/call", json!({ "name": "alpha", "arguments": ["x"] })),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "error": { "code": -32602, "message": "Invalid arguments" }
            })
        );
    }

    #[test]
    fn tools_call_without_arguments_passes_empty_object() {
        let app = app().with_tool(Box::new(StubTool {
            name: "alpha",
            description: "甲",
            fail: false,
        }));
        let session = open_session(&app);
        // 不带 arguments：工具拿到的是空对象，结果是正常的成功形状
        let resp = post(
            &app,
            Some(&session),
            &rpc(2, "tools/call", json!({ "name": "alpha" })),
        );
        assert_eq!(resp.status, 200);
        assert_eq!(
            body_json(&resp),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [ { "type": "text", "text": r#"{"echo":{}}"# } ],
                    "isError": false
                }
            })
        );
    }

    #[test]
    fn valid_notification_is_202_with_empty_body() {
        let app = app();
        let session = open_session(&app);
        let notification = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
        let resp = post(&app, Some(&session), &notification);
        assert_eq!(resp.status, 202);
        assert!(resp.body.is_empty(), "202 不带响应体");
        assert_eq!(app.sessions.len(), 1, "通知不会结束会话");
    }

    #[test]
    fn initialize_as_notification_is_400() {
        let app = app();
        let body = json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": { "protocolVersion": PROTOCOL_VERSION }
        });
        let resp = post(&app, None, &body);
        assert_eq!(resp.status, 400);
        assert_eq!(body_json(&resp), no_valid_session(Value::Null));
        assert_eq!(app.sessions.len(), 0, "通知形式的 initialize 不建会话");
    }

    #[test]
    fn sessions_expire_after_ttl() {
        let store = SessionStore::with_limits(Duration::from_millis(1), 64);
        let now = Instant::now();
        let id = store.create(now).expect("建会话应成功");
        assert!(store.touch(&id, now), "未过期时 touch 应成功");
        let later = now + Duration::from_secs(1);
        assert!(!store.touch(&id, later), "超过 TTL 后 touch 应失败");
        assert_eq!(store.len(), 0, "过期会话在 touch 时被清掉");
    }

    #[test]
    fn session_capacity_is_bounded() {
        let store = SessionStore::with_limits(Duration::from_secs(60), 2);
        let now = Instant::now();
        let first = store.create(now).expect("第一个会话");
        let second = store.create(now).expect("第二个会话");
        assert_ne!(first, second);
        assert_eq!(store.len(), 2);
        assert_eq!(store.create(now).unwrap_err(), "too many sessions");

        // 腾出一个位置后又能建了
        assert!(store.remove(&first));
        store.create(now).expect("腾出位置后应能再建");
        assert_eq!(store.len(), 2);
    }
}
