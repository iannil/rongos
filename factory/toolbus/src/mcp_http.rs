//! MCP Streamable HTTP 客户端：一次会话走 initialize → notifications/initialized → tools/call。

use crate::proxy::ToolExecError;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::time::{Duration, Instant};

/// 本客户端只说这一个 MCP 协议版本。
pub const PROTOCOL_VERSION: &str = "2025-03-26";
/// 一次响应（JSON 整读或 SSE 累计）最多读这么多字节。
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const CLIENT_NAME: &str = "rongos-factoryd";
const CLIENT_VERSION: &str = "0.1.0";
/// 结束会话的 DELETE 最多等这么久；实际超时取它与调用方剩余预算里较小的那个。
const DELETE_LIMIT: Duration = Duration::from_secs(2);
/// 错误信息里带的响应体片段长度。
const SNIPPET_BYTES: usize = 200;

/// 一次 HTTP 往返的请求。`method` 只有 `"POST"` 与 `"DELETE"` 两种。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 一次 HTTP 往返的响应。头名字一律小写。
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Box<dyn Read + Send>,
}

#[derive(Debug)]
pub enum TransportError {
    Timeout(String),
    Other(String),
}

pub trait HttpTransport: Send + Sync {
    fn send(&self, req: HttpRequest, timeout: Duration) -> Result<HttpResponse, TransportError>;
}

/// 生产传输：ureq，不跟随重定向（免得令牌被带到别处），状态码不自动转成错误。
/// 不读环境变量代理（`ALL_PROXY` / `HTTPS_PROXY` / `HTTP_PROXY`）：工具服务恒在本机回环，
/// 走代理只会把 `Authorization: Bearer <令牌>` 带给代理。
pub struct UreqTransport;

impl HttpTransport for UreqTransport {
    fn send(&self, req: HttpRequest, timeout: Duration) -> Result<HttpResponse, TransportError> {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .build()
            .new_agent();
        let resp = if req.method == "DELETE" {
            let mut builder = agent.delete(req.url.as_str());
            for (name, value) in &req.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            // DELETE 不带请求体：既不发 Content-Length 也不发 Transfer-Encoding
            builder.call()
        } else {
            let mut builder = agent.post(req.url.as_str());
            for (name, value) in &req.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            builder.send(req.body.as_slice())
        }
        .map_err(|e| match e {
            ureq::Error::Timeout(_) => {
                TransportError::Timeout(format!("MCP HTTP 调用超时 ({})", req.url))
            }
            other => TransportError::Other(format!("MCP HTTP 调用失败 ({}): {other}", req.url)),
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body = resp.into_body().into_reader();
        Ok(HttpResponse {
            status,
            headers,
            body: Box::new(body),
        })
    }
}

pub struct McpHttpClient<T: HttpTransport> {
    transport: T,
}

impl<T: HttpTransport> McpHttpClient<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// 一次完整会话，返回 tools/call 的 `result`（原样，不拆 content）。
    pub fn call_tool(
        &self,
        url: &str,
        bearer: Option<&str>,
        method: &str,
        arguments: &Value,
        limit: Duration,
    ) -> Result<Value, ToolExecError> {
        let (_, result) = self.session(
            url,
            bearer,
            limit,
            "tools/call",
            json!({ "name": method, "arguments": arguments }),
        )?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(ToolExecError::Tool(format!(
                "MCP 工具返回错误: {}",
                tool_error_text(&result)
            )));
        }
        Ok(result)
    }

    /// 仅供已固定受控路由的调用方。保留 isError，让调用方提取无正文丢弃回执。
    pub fn controlled_search(
        &self,
        url: &str,
        bearer: &str,
        args: &Value,
        limit: Duration,
    ) -> Result<Value, ToolExecError> {
        self.session(
            url,
            Some(bearer),
            limit,
            "tools/call",
            json!({"name":"kb_search","arguments":args}),
        )
        .map(|(_, result)| result)
    }

    /// 此方法由 Toolsvc 在确认前消费会话。成功后不再等待任何清理 I/O。
    pub fn confirm_kb_revision(
        &self,
        url: &str,
        bearer: &str,
        limit: Duration,
    ) -> Result<Value, ToolExecError> {
        let mut session = Session::new(&self.transport, url, Some(bearer), limit);
        let result = session.run("rongos/kb_revision", json!({}));
        if result.is_err() {
            session.close();
        }
        result.map(|(_, value)| value)
    }

    /// 探活：initialize → notifications/initialized → tools/list。返回 (serverInfo.name, 工具名集合)。
    pub fn probe(
        &self,
        url: &str,
        bearer: Option<&str>,
        limit: Duration,
    ) -> Result<(String, BTreeSet<String>), String> {
        let (init, list) = self
            .session(url, bearer, limit, "tools/list", json!({}))
            .map_err(|e| e.to_string())?;
        let name = init
            .get("serverInfo")
            .and_then(|s| s.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("mcp-server")
            .to_string();
        let tools = list
            .get("tools")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok((name, tools))
    }

    /// 握手 → 通知 → 一次 id=2 的请求，返回 (initialize 的 `result`, 该请求的 `result`)。
    /// 无论成败，结束时都回收会话（预算耗尽时由 `Session::close` 自己跳过）。
    fn session(
        &self,
        url: &str,
        bearer: Option<&str>,
        limit: Duration,
        method: &str,
        params: Value,
    ) -> Result<(Value, Value), ToolExecError> {
        let mut session = Session::new(&self.transport, url, bearer, limit);
        let outcome = session.run(method, params);
        session.close();
        outcome
    }
}

/// 一次 MCP 会话：握手、调用与结束共用一个时限。
struct Session<'a, T: HttpTransport> {
    transport: &'a T,
    url: &'a str,
    bearer: Option<&'a str>,
    deadline: Instant,
    /// initialize 之后才带协议版本头。
    after_initialize: bool,
    session_id: Option<String>,
}

impl<'a, T: HttpTransport> Session<'a, T> {
    fn new(transport: &'a T, url: &'a str, bearer: Option<&'a str>, limit: Duration) -> Self {
        Self {
            transport,
            url,
            bearer,
            deadline: Instant::now() + limit,
            after_initialize: false,
            session_id: None,
        }
    }

    /// 握手 → 通知 → 一次 id=2 的请求。
    fn run(&mut self, method: &str, params: Value) -> Result<(Value, Value), ToolExecError> {
        let init = self.initialize()?;
        self.notify_initialized()?;
        let result = self.request(2, method, params)?;
        Ok((init, result))
    }

    fn initialize(&mut self) -> Result<Value, ToolExecError> {
        let params = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": CLIENT_NAME, "version": CLIENT_VERSION }
        });
        let resp = self.send_post(&rpc(1, "initialize", params))?;
        let session_header = header_value(&resp.headers, "mcp-session-id").map(str::to_string);
        // 会话号先收下：后面任何一步失败都要用它回收会话
        if let Some(sid) = session_header {
            if !is_valid_session_id(&sid) {
                return Err(ToolExecError::Tool(
                    "MCP 服务端返回的 Mcp-Session-Id 非法".into(),
                ));
            }
            self.session_id = Some(sid);
        }
        let result = read_response(resp, 1, self.url)?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if version != PROTOCOL_VERSION {
            return Err(ToolExecError::Tool(format!(
                "MCP 服务端协议版本不支持: {version}"
            )));
        }
        self.after_initialize = true;
        Ok(result)
    }

    fn notify_initialized(&mut self) -> Result<(), ToolExecError> {
        let body = json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} });
        let resp = self.send_post(&body)?;
        if !(200..300).contains(&resp.status) {
            return Err(ToolExecError::Tool(format!(
                "MCP notifications/initialized 被拒绝: HTTP {}",
                resp.status
            )));
        }
        Ok(())
    }

    fn request(&mut self, id: i64, method: &str, params: Value) -> Result<Value, ToolExecError> {
        let resp = self.send_post(&rpc(id, method, params))?;
        read_response(resp, id, self.url)
    }

    /// 结束会话：只带会话号、协议版本与鉴权头，不带请求体。任何错误都忽略。
    /// 调用方的预算已经用完时直接跳过——不发零超时的请求。
    fn close(&self) {
        let Some(session_id) = &self.session_id else {
            return;
        };
        let Some(remaining) = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return;
        };
        let timeout = remaining.min(DELETE_LIMIT);
        let mut headers = vec![
            ("Mcp-Session-Id".to_string(), session_id.clone()),
            (
                "MCP-Protocol-Version".to_string(),
                PROTOCOL_VERSION.to_string(),
            ),
        ];
        if let Some(bearer) = self.bearer.filter(|b| !b.is_empty()) {
            headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
        }
        let req = HttpRequest {
            method: "DELETE",
            url: self.url.to_string(),
            headers,
            body: Vec::new(),
        };
        let _ = self.transport.send(req, timeout);
    }

    fn send_post(&mut self, body: &Value) -> Result<HttpResponse, ToolExecError> {
        let timeout = self
            .deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| ToolExecError::Timeout(format!("MCP HTTP 调用超时 ({})", self.url)))?;
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
        ];
        if self.after_initialize {
            headers.push((
                "MCP-Protocol-Version".to_string(),
                PROTOCOL_VERSION.to_string(),
            ));
        }
        if let Some(session_id) = &self.session_id {
            headers.push(("Mcp-Session-Id".to_string(), session_id.clone()));
        }
        if let Some(bearer) = self.bearer.filter(|b| !b.is_empty()) {
            headers.push(("Authorization".to_string(), format!("Bearer {bearer}")));
        }
        let req = HttpRequest {
            method: "POST",
            url: self.url.to_string(),
            headers,
            body: serde_json::to_vec(body)
                .map_err(|e| ToolExecError::Tool(format!("序列化 MCP 请求失败: {e}")))?,
        };
        self.transport.send(req, timeout).map_err(|e| match e {
            TransportError::Timeout(m) => ToolExecError::Timeout(m),
            TransportError::Other(m) => ToolExecError::Tool(m),
        })
    }
}

fn rpc(id: i64, method: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn header_value<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// 会话号必须是 1..=256 个可见 ASCII 字符。
fn is_valid_session_id(sid: &str) -> bool {
    !sid.is_empty() && sid.len() <= 256 && sid.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// 读一次响应：先看状态码，再按 content-type 分流解析，最后取 `result`。
fn read_response(resp: HttpResponse, want_id: i64, url: &str) -> Result<Value, ToolExecError> {
    if !(200..300).contains(&resp.status) {
        let mut snippet = Vec::new();
        let _ = resp
            .body
            .take(SNIPPET_BYTES as u64)
            .read_to_end(&mut snippet);
        return Err(ToolExecError::Tool(format!(
            "MCP HTTP 状态码 {} ({url}): {}",
            resp.status,
            String::from_utf8_lossy(&snippet)
        )));
    }
    let content_type = header_value(&resp.headers, "content-type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let obj = if content_type.contains("text/event-stream") {
        read_sse(resp.body, want_id, url)?
    } else {
        read_json(resp.body, want_id, url)?
    };
    if let Some(err) = obj.get("error").filter(|v| !v.is_null()) {
        let code = err.get("code").cloned().unwrap_or(Value::Null);
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        return Err(ToolExecError::Tool(format!(
            "MCP 返回错误 {code}: {message}"
        )));
    }
    match obj.get("result") {
        Some(result) => Ok(result.clone()),
        None => Err(ToolExecError::Tool("MCP 响应缺少 result".into())),
    }
}

fn read_json(body: Box<dyn Read + Send>, want_id: i64, url: &str) -> Result<Value, ToolExecError> {
    let mut buf = Vec::new();
    body.take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| body_error(e, url))?;
    if buf.len() > MAX_RESPONSE_BYTES {
        return Err(ToolExecError::Tool("MCP 响应超过 4 MiB".into()));
    }
    let val: Value = serde_json::from_slice(&buf)
        .map_err(|e| ToolExecError::Tool(format!("MCP 响应不是合法 JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(ToolExecError::Tool("MCP 响应不是 JSON 对象".into()));
    };
    if obj.get("id") != Some(&json!(want_id)) {
        let got = obj.get("id").cloned().unwrap_or(Value::Null);
        return Err(ToolExecError::Tool(format!(
            "MCP 响应 id 不匹配: 期望 {want_id}，实际 {got}"
        )));
    }
    Ok(val)
}

/// 按 SSE 逐行解析，拿到 `id` 等于期望值的 `message` 事件为止。
fn read_sse(body: Box<dyn Read + Send>, want_id: i64, url: &str) -> Result<Value, ToolExecError> {
    let mut reader = BufReader::new(body.take(MAX_RESPONSE_BYTES as u64 + 1));
    let mut total = 0usize;
    let mut event = String::from("message");
    let mut data: Vec<String> = Vec::new();
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let n = reader
            .read_until(b'\n', &mut line)
            .map_err(|e| body_error(e, url))?;
        if n == 0 {
            break;
        }
        total += n;
        if total > MAX_RESPONSE_BYTES {
            return Err(ToolExecError::Tool("MCP 响应超过 4 MiB".into()));
        }
        let text = String::from_utf8_lossy(&line);
        let text = text.trim_end_matches(['\n', '\r']);
        if text.is_empty() {
            if let Some(obj) = dispatch_sse(&event, &data, want_id)? {
                return Ok(obj);
            }
            event = String::from("message");
            data.clear();
            continue;
        }
        if text.starts_with(':') {
            continue;
        }
        let Some((field, value)) = text.split_once(':') else {
            continue;
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = value.to_string(),
            "data" => data.push(value.to_string()),
            _ => {}
        }
    }
    Err(ToolExecError::Tool("MCP SSE 流在收到响应前结束".into()))
}

/// 派发一个 SSE 事件：只有 `message` 且 `id` 对得上的合法 JSON 对象才算数。
fn dispatch_sse(
    event: &str,
    data: &[String],
    want_id: i64,
) -> Result<Option<Value>, ToolExecError> {
    if event != "message" || data.is_empty() {
        return Ok(None);
    }
    let joined = data.join("\n");
    let val: Value = serde_json::from_str(&joined)
        .map_err(|_| ToolExecError::Tool("MCP SSE data 不是合法 JSON".into()))?;
    let matched = val
        .as_object()
        .is_some_and(|o| o.get("id") == Some(&json!(want_id)));
    Ok(matched.then_some(val))
}

fn body_error(e: std::io::Error, url: &str) -> ToolExecError {
    if e.kind() == std::io::ErrorKind::TimedOut {
        ToolExecError::Timeout(format!("MCP HTTP 调用超时 ({url})"))
    } else {
        ToolExecError::Tool(format!("读取 MCP HTTP 响应失败: {e}"))
    }
}

/// `result.isError` 为真时取给用户看的文字：第一个 text 项，最多 200 个字符。
fn tool_error_text(result: &Value) -> String {
    let text = result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .find(|item| item.get("type").and_then(Value::as_str) == Some("text"))
                .and_then(|item| item.get("text"))
                .and_then(Value::as_str)
        })
        .unwrap_or_default();
    text.chars().take(200).collect()
}

// The Bundle sandbox cannot see the system credential. Its private copy must
// belong to the service UID. All other token paths retain the root-only policy.
fn factory_token_owner(path: &Path, uid: u32, service: u32, mode: u32, links: u64) -> bool {
    path == Path::new("/var/lib/rongos/apps/org.rongos.factory/toolsvc.token")
        && service != 0
        && uid == service
        && mode == 0o600
        && links == 1
}

// 受控模式的路由和私钥目录不属于通用插件配置，含经父目录链接解析的路径。
pub(crate) fn reserved_kb_file(path: &Path) -> bool {
    let reserved = |p: &Path| p.iter().any(|part| part == "kb-private");
    std::env::var_os("RONGOS_FACTORY_CONTROLLED_KB").is_some()
        && (reserved(path) || path.canonicalize().is_ok_and(|p| reserved(&p)))
}

pub fn load_bearer_token(path: &Path) -> Result<String, String> {
    if reserved_kb_file(path) {
        return Err("受控目录不允许用作插件凭据".into());
    }
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("读取令牌文件失败 ({}): {e}", path.display()))?;
    let md = file.metadata().map_err(|e| e.to_string())?;
    if !md.is_file() {
        return Err(format!("令牌文件不是普通文件: {}", path.display()));
    }
    let mode = md.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "令牌文件权限必须是 0600: {}（当前 {mode:04o}）",
            path.display()
        ));
    }
    if (md.uid() != 0 || md.gid() != 0)
        && !factory_token_owner(path, md.uid(), unsafe { libc::geteuid() }, mode, md.nlink())
    {
        return Err(format!(
            "令牌文件必须属于 root:root: {}（当前 uid={} gid={}）",
            path.display(),
            md.uid(),
            md.gid()
        ));
    }
    if md.len() == 0 || md.len() > 4096 {
        return Err(format!("令牌文件为空或超过 4096 字节: {}", path.display()));
    }
    let mut text = String::new();
    file.take(4097)
        .read_to_string(&mut text)
        .map_err(|e| format!("读取令牌文件失败 ({}): {e}", path.display()))?;
    if text.len() > 4096 {
        return Err("令牌文件超过 4096 字节".into());
    }
    let token = text.trim();
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err(format!("令牌文件内容非法: {}", path.display()));
    }
    Ok(token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{LocalToolExecutor, ToolExecutor};
    use crate::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolTransport};
    use factory_core::roles::Stage;
    use std::collections::VecDeque;
    use std::io::Cursor;
    use std::sync::Mutex;

    const URL: &str = "http://127.0.0.1:9/mcp";

    /// 预设响应：要么回一个响应，要么回一个传输错误。
    enum Preset {
        Reply(u16, Vec<(String, String)>, Vec<u8>),
        Fail(TransportError),
        /// 先睡一会儿再回一个传输错误（模拟 ureq 的 timeout_global 到期）。
        SlowFail(Duration, TransportError),
    }

    #[derive(Default)]
    struct FixtureTransport {
        responses: Mutex<VecDeque<Preset>>,
        requests: Mutex<Vec<HttpRequest>>,
    }

    impl FixtureTransport {
        fn with(presets: Vec<Preset>) -> Self {
            Self {
                responses: Mutex::new(presets.into()),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<HttpRequest> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl HttpTransport for FixtureTransport {
        fn send(
            &self,
            req: HttpRequest,
            _timeout: Duration,
        ) -> Result<HttpResponse, TransportError> {
            let nth = {
                let mut reqs = self.requests.lock().unwrap();
                reqs.push(req);
                reqs.len()
            };
            match self.responses.lock().unwrap().pop_front() {
                Some(Preset::Reply(status, headers, body)) => Ok(HttpResponse {
                    status,
                    headers,
                    body: Box::new(Cursor::new(body)),
                }),
                Some(Preset::Fail(e)) => Err(e),
                Some(Preset::SlowFail(delay, e)) => {
                    std::thread::sleep(delay);
                    Err(e)
                }
                None => panic!("夹具没有为第 {nth} 个请求预设响应"),
            }
        }
    }

    fn json_reply(status: u16, headers: Vec<(String, String)>, body: Value) -> Preset {
        Preset::Reply(
            status,
            headers,
            serde_json::to_vec(&body).expect("夹具响应可序列化"),
        )
    }

    fn init_result() -> Value {
        json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "fixture", "version": "0.1.0" }
        })
    }

    /// initialize 的 200 响应；`session` 非空时带会话号。
    fn init_reply(session: Option<&str>) -> Preset {
        let mut headers = vec![("content-type".to_string(), "application/json".to_string())];
        if let Some(s) = session {
            headers.push(("Mcp-Session-Id".to_string(), s.to_string()));
        }
        json_reply(
            200,
            headers,
            json!({ "jsonrpc": "2.0", "id": 1, "result": init_result() }),
        )
    }

    fn notif_reply() -> Preset {
        Preset::Reply(202, Vec::new(), Vec::new())
    }

    fn tool_reply(result: Value) -> Preset {
        json_reply(
            200,
            vec![("content-type".to_string(), "application/json".to_string())],
            json!({ "jsonrpc": "2.0", "id": 2, "result": result }),
        )
    }

    fn header<'r>(req: &'r HttpRequest, name: &str) -> Option<&'r str> {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_json(req: &HttpRequest) -> Value {
        serde_json::from_slice(&req.body).expect("请求体是 JSON")
    }

    fn call(
        client: &McpHttpClient<FixtureTransport>,
        bearer: Option<&str>,
    ) -> Result<Value, ToolExecError> {
        client.call_tool(
            URL,
            bearer,
            "kb_search",
            &json!({ "query": "x" }),
            Duration::from_secs(5),
        )
    }

    #[test]
    fn call_tool_sends_handshake_then_tools_call_and_returns_result() {
        let presets = || {
            vec![
                init_reply(Some("S1")),
                notif_reply(),
                tool_reply(json!({ "ok": true })),
                Preset::Reply(404, Vec::new(), Vec::new()),
            ]
        };

        let client = McpHttpClient::new(FixtureTransport::with(presets()));
        let out = call(&client, Some("tok")).expect("调用应成功");
        assert_eq!(out, json!({ "ok": true }));

        let reqs = client.transport.requests();
        let posts: Vec<&HttpRequest> = reqs.iter().filter(|r| r.method == "POST").collect();
        assert_eq!(posts.len(), 3, "握手 + 通知 + 调用，共三次 POST");
        for req in &posts {
            assert_eq!(req.url, URL);
            assert_eq!(header(req, "content-type"), Some("application/json"));
            assert_eq!(
                header(req, "accept"),
                Some("application/json, text/event-stream")
            );
            assert_eq!(header(req, "authorization"), Some("Bearer tok"));
        }
        let methods: Vec<String> = posts
            .iter()
            .map(|r| body_json(r)["method"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            methods,
            ["initialize", "notifications/initialized", "tools/call"]
        );

        let first = body_json(&reqs[0]);
        assert_eq!(first["id"], json!(1));
        assert_eq!(first["params"]["protocolVersion"], json!(PROTOCOL_VERSION));
        assert_eq!(
            first["params"]["clientInfo"]["name"],
            json!("rongos-factoryd")
        );
        assert_eq!(
            header(&reqs[0], "mcp-session-id"),
            None,
            "握手时还没有会话号"
        );
        assert_eq!(
            header(&reqs[0], "mcp-protocol-version"),
            None,
            "握手时不带协议版本头"
        );

        let notif = body_json(&reqs[1]);
        assert!(notif.get("id").is_none(), "通知不带 id");
        for req in &posts[1..] {
            assert_eq!(header(req, "mcp-session-id"), Some("S1"));
            assert_eq!(header(req, "mcp-protocol-version"), Some(PROTOCOL_VERSION));
        }

        let call_body = body_json(&reqs[2]);
        assert_eq!(call_body["id"], json!(2));
        assert_eq!(call_body["params"]["name"], json!("kb_search"));
        assert_eq!(call_body["params"]["arguments"], json!({ "query": "x" }));

        // 不带 bearer：三个请求都没有 Authorization
        let anon = McpHttpClient::new(FixtureTransport::with(presets()));
        assert_eq!(
            call(&anon, None).expect("匿名调用应成功"),
            json!({ "ok": true })
        );
        for req in anon.transport.requests() {
            assert_eq!(header(&req, "authorization"), None);
        }
    }

    #[test]
    fn call_tool_reads_sse_response() {
        let sse = concat!(
            ": keep-alive\r\n",
            "\r\n",
            "event: message\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{\"other\":true}}\r\n",
            "\r\n",
            "event: ping\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ignored\":true}}\r\n",
            "\r\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":2,\r\n",
            "data: \"result\":{\"ok\":\"sse\"}}\r\n",
            "\r\n",
        );
        let presets = vec![
            init_reply(None),
            notif_reply(),
            Preset::Reply(
                200,
                vec![("Content-Type".to_string(), "text/event-stream".to_string())],
                sse.as_bytes().to_vec(),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        let out = call(&client, None).expect("SSE 响应应成功解析");
        assert_eq!(
            out,
            json!({ "ok": "sse" }),
            "只认 id=2 的 message 事件，且两行 data 要拼起来"
        );
    }

    #[test]
    fn call_tool_deletes_the_session_when_the_server_gave_one() {
        let presets = || {
            vec![
                init_reply(Some("S1")),
                notif_reply(),
                tool_reply(json!({ "ok": true })),
                Preset::Reply(404, Vec::new(), Vec::new()),
            ]
        };

        let client = McpHttpClient::new(FixtureTransport::with(presets()));
        assert_eq!(
            call(&client, Some("tok")).expect("调用应成功"),
            json!({ "ok": true })
        );
        let reqs = client.transport.requests();
        assert_eq!(reqs.len(), 4, "成功后再发一个 DELETE");
        let del = &reqs[3];
        assert_eq!(del.method, "DELETE");
        assert_eq!(del.url, URL);
        assert!(del.body.is_empty());
        assert_eq!(header(del, "mcp-session-id"), Some("S1"));
        assert_eq!(header(del, "mcp-protocol-version"), Some(PROTOCOL_VERSION));
        assert_eq!(header(del, "authorization"), Some("Bearer tok"));
        assert_eq!(header(del, "content-type"), None);
        assert_eq!(header(del, "accept"), None);

        // DELETE 失败不影响调用结果
        let mut failing = presets();
        failing[3] = Preset::Fail(TransportError::Other("连接断了".into()));
        let client = McpHttpClient::new(FixtureTransport::with(failing));
        assert_eq!(
            call(&client, Some("tok")).expect("DELETE 失败时调用仍应成功"),
            json!({ "ok": true })
        );
    }

    #[test]
    fn call_tool_skips_delete_without_session() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            tool_reply(json!({ "ok": true })),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        assert_eq!(
            call(&client, None).expect("调用应成功"),
            json!({ "ok": true })
        );
        assert_eq!(
            client.transport.requests().len(),
            3,
            "服务端没给会话号就不发 DELETE"
        );
    }

    #[test]
    fn failed_tools_call_still_closes_the_session() {
        let presets = vec![
            init_reply(Some("S1")),
            notif_reply(),
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "error": { "code": -32602, "message": "Invalid params" }
                }),
            ),
            Preset::Reply(404, Vec::new(), Vec::new()),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, Some("tok")) {
            Err(ToolExecError::Tool(m)) => assert!(m.contains("-32602"), "{m}"),
            other => panic!("JSON-RPC error 应是工具错误: {other:?}"),
        }
        let reqs = client.transport.requests();
        assert_eq!(reqs.len(), 4, "调用失败也要回收会话");
        assert_eq!(reqs[3].method, "DELETE");
        assert_eq!(header(&reqs[3], "mcp-session-id"), Some("S1"));
        assert_eq!(
            header(&reqs[3], "mcp-protocol-version"),
            Some(PROTOCOL_VERSION)
        );
        assert_eq!(header(&reqs[3], "authorization"), Some("Bearer tok"));
    }

    #[test]
    fn exhausted_budget_skips_the_session_close() {
        let presets = vec![
            init_reply(Some("S1")),
            notif_reply(),
            Preset::SlowFail(
                Duration::from_millis(500),
                TransportError::Timeout(format!("MCP HTTP 调用超时 ({URL})")),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        let outcome = client.call_tool(
            URL,
            Some("tok"),
            "kb_search",
            &json!({}),
            Duration::from_millis(250),
        );
        assert!(
            matches!(outcome, Err(ToolExecError::Timeout(_))),
            "{outcome:?}"
        );
        assert_eq!(
            client.transport.requests().len(),
            3,
            "预算已用完，不再发 DELETE"
        );
    }

    #[test]
    fn failed_initialize_body_still_closes_the_session() {
        let presets = vec![
            Preset::Reply(
                200,
                vec![
                    ("content-type".to_string(), "application/json".to_string()),
                    ("Mcp-Session-Id".to_string(), "S7".to_string()),
                ],
                b"{ not json".to_vec(),
            ),
            Preset::Reply(404, Vec::new(), Vec::new()),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, Some("tok")) {
            Err(ToolExecError::Tool(m)) => assert!(m.contains("不是合法 JSON"), "{m}"),
            other => panic!("initialize 响应体读取失败必须报错: {other:?}"),
        }
        let reqs = client.transport.requests();
        assert_eq!(reqs.len(), 2, "握手响应体读失败也要回收会话");
        assert_eq!(reqs[1].method, "DELETE");
        assert_eq!(header(&reqs[1], "mcp-session-id"), Some("S7"));
        assert_eq!(
            header(&reqs[1], "mcp-protocol-version"),
            Some(PROTOCOL_VERSION)
        );
    }

    #[test]
    fn jsonrpc_error_response_is_a_tool_error() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "error": { "code": -32601, "message": "Method not found" }
                }),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => {
                assert!(m.contains("-32601"), "{m}");
                assert!(m.contains("Method not found"), "{m}");
            }
            other => panic!("JSON-RPC error 应是工具错误: {other:?}"),
        }
    }

    #[test]
    fn mismatched_id_is_rejected() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({ "jsonrpc": "2.0", "id": 7, "result": { "ok": true } }),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => {
                assert!(m.contains("id 不匹配"), "{m}");
                assert!(m.contains("期望 2"), "{m}");
                assert!(m.contains("实际 7"), "{m}");
            }
            other => panic!("id 对不上必须报错: {other:?}"),
        }
    }

    #[test]
    fn missing_result_is_rejected() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({ "jsonrpc": "2.0", "id": 2 }),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP 响应缺少 result"),
            other => panic!("没有 result 必须报错: {other:?}"),
        }
    }

    #[test]
    fn non_2xx_status_is_a_tool_error_with_status_and_snippet() {
        let presets = vec![Preset::Reply(
            401,
            vec![("content-type".to_string(), "application/json".to_string())],
            b"unauthorized: bad credentials".to_vec(),
        )];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, Some("tok")) {
            Err(ToolExecError::Tool(m)) => {
                assert!(m.contains("401"), "{m}");
                assert!(m.contains("unauthorized: bad credentials"), "{m}");
                assert!(!m.contains("tok"), "错误信息里不得出现令牌原文: {m}");
            }
            other => panic!("非 2xx 必须是工具错误: {other:?}"),
        }
    }

    #[test]
    fn notification_rejected_status_fails_the_call() {
        let presets = vec![init_reply(None), Preset::Reply(403, Vec::new(), Vec::new())];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => {
                assert_eq!(m, "MCP notifications/initialized 被拒绝: HTTP 403")
            }
            other => panic!("通知被拒必须让整次调用失败: {other:?}"),
        }
        assert_eq!(
            client.transport.requests().len(),
            2,
            "通知被拒后不再发 tools/call"
        );
    }

    #[test]
    fn transport_timeout_maps_to_timeout_error() {
        let presets = vec![Preset::Fail(TransportError::Timeout(format!(
            "MCP HTTP 调用超时 ({URL})"
        )))];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Timeout(m)) => assert_eq!(m, format!("MCP HTTP 调用超时 ({URL})")),
            other => panic!("传输超时必须映射为超时: {other:?}"),
        }
    }

    #[test]
    fn unsupported_protocol_version_is_rejected() {
        let presets = vec![json_reply(
            200,
            vec![("content-type".to_string(), "application/json".to_string())],
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": { "protocolVersion": "2024-11-05", "serverInfo": { "name": "old" } }
            }),
        )];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP 服务端协议版本不支持: 2024-11-05"),
            other => panic!("协议版本对不上必须报错: {other:?}"),
        }
    }

    #[test]
    fn tool_result_with_is_error_is_a_tool_error() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            tool_reply(json!({
                "content": [ { "type": "image", "data": "x" }, { "type": "text", "text": "仓库不存在" } ],
                "isError": true
            })),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP 工具返回错误: 仓库不存在"),
            other => panic!("isError 必须转成工具错误: {other:?}"),
        }
    }

    #[test]
    fn response_larger_than_limit_is_rejected() {
        let presets = vec![Preset::Reply(
            200,
            vec![("content-type".to_string(), "application/json".to_string())],
            vec![b' '; MAX_RESPONSE_BYTES + 1],
        )];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP 响应超过 4 MiB"),
            other => panic!("超长响应必须被拒: {other:?}"),
        }
    }

    #[test]
    fn invalid_session_id_is_rejected() {
        let presets = vec![Preset::Reply(
            200,
            vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("mcp-session-id".to_string(), "bad id".to_string()),
            ],
            serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": 1, "result": init_result() }))
                .unwrap(),
        )];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP 服务端返回的 Mcp-Session-Id 非法"),
            other => panic!("非法会话号必须报错: {other:?}"),
        }
    }

    #[test]
    fn sse_stream_ending_before_the_response_is_an_error() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            Preset::Reply(
                200,
                vec![("content-type".to_string(), "text/event-stream".to_string())],
                b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":99,\"result\":{}}\n\n".to_vec(),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        match call(&client, None) {
            Err(ToolExecError::Tool(m)) => assert_eq!(m, "MCP SSE 流在收到响应前结束"),
            other => panic!("流提前结束必须报错: {other:?}"),
        }
    }

    #[test]
    fn probe_returns_server_name_and_tool_names() {
        let presets = vec![
            init_reply(None),
            notif_reply(),
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": { "tools": [ { "name": "kb_search" }, { "name": "secret_scan" }, { "no": "name" } ] }
                }),
            ),
        ];
        let client = McpHttpClient::new(FixtureTransport::with(presets));
        let (name, tools) = client
            .probe(URL, None, Duration::from_secs(5))
            .expect("探活应成功");
        assert_eq!(name, "fixture");
        assert_eq!(
            tools,
            ["kb_search".to_string(), "secret_scan".to_string()]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        let reqs = client.transport.requests();
        assert_eq!(reqs.len(), 3);
        assert_eq!(body_json(&reqs[2])["method"], json!("tools/list"));
        assert_eq!(body_json(&reqs[2])["params"], json!({}));
    }

    #[test]
    fn probe_deletes_the_session_when_the_server_gave_one() {
        let list = || {
            json_reply(
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                json!({ "jsonrpc": "2.0", "id": 2, "result": { "tools": [ { "name": "kb_search" } ] } }),
            )
        };

        // 服务端给了会话号：tools/list 之后再发一个 DELETE
        let client = McpHttpClient::new(FixtureTransport::with(vec![
            init_reply(Some("S9")),
            notif_reply(),
            list(),
            Preset::Reply(404, Vec::new(), Vec::new()),
        ]));
        let (name, tools) = client
            .probe(URL, Some("tok"), Duration::from_secs(5))
            .expect("探活应成功");
        assert_eq!(name, "fixture");
        assert_eq!(
            tools,
            ["kb_search".to_string()]
                .into_iter()
                .collect::<BTreeSet<_>>()
        );
        let reqs = client.transport.requests();
        assert_eq!(reqs.len(), 4, "三次 POST 加一个 DELETE");
        let del = &reqs[3];
        assert_eq!(del.method, "DELETE");
        assert!(del.body.is_empty());
        assert_eq!(header(del, "mcp-session-id"), Some("S9"));
        assert_eq!(header(del, "mcp-protocol-version"), Some(PROTOCOL_VERSION));
        assert_eq!(header(del, "authorization"), Some("Bearer tok"));
        assert_eq!(header(del, "content-type"), None);
        assert_eq!(header(del, "accept"), None);

        // 服务端没给会话号：只有三次请求
        let client = McpHttpClient::new(FixtureTransport::with(vec![
            init_reply(None),
            notif_reply(),
            list(),
        ]));
        client
            .probe(URL, None, Duration::from_secs(5))
            .expect("探活应成功");
        assert_eq!(
            client.transport.requests().len(),
            3,
            "没有会话号就不发 DELETE"
        );
    }

    #[test]
    fn bundled_token_accepts_only_the_private_factory_copy() {
        let token = Path::new("/var/lib/rongos/apps/org.rongos.factory/toolsvc.token");
        assert!(factory_token_owner(token, 501, 501, 0o600, 1));
        assert!(!factory_token_owner(token, 501, 502, 0o600, 1));
        assert!(!factory_token_owner(token, 501, 501, 0o644, 1));
        assert!(!factory_token_owner(token, 501, 501, 0o600, 2));
        assert!(!factory_token_owner(Path::new("/etc/rongos/toolsvc.token"), 501, 501, 0o600, 1));
    }

    #[test]
    fn load_bearer_token_enforces_mode_and_owner() {
        let path =
            std::env::temp_dir().join(format!("rongos-mcp-token-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "tok").unwrap();

        // 权限检查排在属主检查之前：任何 uid 下 0644 都必须被拒
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();
        let err = load_bearer_token(&path).unwrap_err();
        assert!(err.contains("0600"), "{err}");

        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let oversized = "t".repeat(4097);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(load_bearer_token(&path).unwrap(), "tok");

            // 长度与内容检查排在属主检查之后：只有 root 才能走到它们
            std::fs::write(&path, "").unwrap();
            assert!(load_bearer_token(&path).is_err(), "空文件必须被拒");

            std::fs::write(&path, &oversized).unwrap();
            assert!(load_bearer_token(&path).is_err(), "超过 4096 字节必须被拒");

            std::fs::write(&path, "to\nk").unwrap();
            let err = load_bearer_token(&path).unwrap_err();
            assert!(err.contains("令牌文件内容非法"), "{err}");
        } else {
            // 非 root：属主检查先命中，下面这些输入只能断言「被拒」
            let err = load_bearer_token(&path).unwrap_err();
            assert!(err.contains("root:root"), "{err}");
            for content in ["", oversized.as_str(), "to\nk"] {
                std::fs::write(&path, content).unwrap();
                assert!(
                    load_bearer_token(&path).is_err(),
                    "非 root 下 {content:?} 也必须被拒"
                );
            }
        }

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unreachable_url_fails_cleanly_through_the_executor() {
        let plugin = ToolPlugin {
            id: "kb".into(),
            name: "kb".into(),
            stage: Stage::DevBuild,
            slot: "kb.docs".into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpHttp {
                url: "http://127.0.0.1:1/".into(),
                auth_token_file: None,
            },
            policy: ToolPolicy::default(),
            methods: vec![ToolMethod {
                name: "kb_search".into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: json!({ "type": "object", "additionalProperties": false }),
            }],
        };
        let start = Instant::now();
        let err = LocalToolExecutor
            .execute(&plugin, "kb_search", &json!({}), None)
            .unwrap_err();
        assert!(matches!(err, ToolExecError::Tool(_)), "{err:?}");
        assert!(err.to_string().contains("MCP HTTP 调用失败"), "{err}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "不可达 URL 必须及时返回"
        );
    }
}
