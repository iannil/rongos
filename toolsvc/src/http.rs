//! 手写的最小 HTTP/1.1 服务端：一条连接只处理一个请求，响应后即关闭。

use crate::auth;
use crate::mcp;
use crate::App;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 请求行加全部请求头最多这么多字节。
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// 请求体最多这么多字节。
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// 请求头最多这么多条。
pub const MAX_HEADER_COUNT: usize = 64;
/// 同时处理的连接数上限。
pub const MAX_CONNECTIONS: usize = 32;
/// 单条连接的读写超时。
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// 请求目标的最大长度。
const MAX_TARGET_BYTES: usize = 2048;

/// 一个解析好的请求。
#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// 取请求头；名字不区分大小写。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// 一个待写出的响应。
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// JSON 响应。
    pub fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            // `Value` 的序列化不会失败；万一失败也只回一个 null，不让服务线程崩掉
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec()),
        }
    }

    /// 没有响应体的响应。
    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// 写出状态行、各头、`Content-Length`、`Connection: close`、空行与响应体，然后 flush。
    ///
    /// 例外：204 按 RFC 7230 不带 `Content-Length`。
    pub fn write_to(&self, w: &mut impl Write) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {} {}\r\n", self.status, reason_phrase(self.status));
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        if self.status != 204 {
            head.push_str(&format!("Content-Length: {}\r\n", self.body.len()));
        }
        head.push_str("Connection: close\r\n\r\n");
        w.write_all(head.as_bytes())?;
        w.write_all(&self.body)?;
        w.flush()
    }
}

/// 读请求失败的原因。
#[derive(Debug)]
pub enum ReadError {
    BadRequest,
    LengthRequired,
    PayloadTooLarge,
    HeadersTooLarge,
    Io(std::io::Error),
}

/// 状态码对应的原因短语。
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

/// 读一行，这一行必须以 CRLF 结尾。`total` 累计已读的字节数。
///
/// 返回 `Ok(false)` 表示流已结束；字节数超限、不是 CRLF 结尾、编码不是 UTF-8 都是 `BadRequest`。
fn read_crlf_line(
    reader: &mut impl BufRead,
    line: &mut String,
    total: &mut usize,
) -> Result<bool, ReadError> {
    line.clear();
    let n = match reader.read_line(line) {
        Ok(n) => n,
        // 非法字节序列是请求本身的问题，不是 I/O 故障
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => return Err(ReadError::BadRequest),
        Err(e) => return Err(ReadError::Io(e)),
    };
    if n == 0 {
        return Ok(false);
    }
    *total += n;
    if *total > MAX_HEADER_BYTES {
        return Err(ReadError::HeadersTooLarge);
    }
    if !line.ends_with("\r\n") {
        return Err(ReadError::BadRequest);
    }
    Ok(true)
}

/// 解析请求行 `METHOD SP target SP HTTP/1.x CRLF`，返回方法与目标。
fn parse_request_line(line: &str) -> Result<(String, String), ReadError> {
    let line = line.strip_suffix("\r\n").ok_or(ReadError::BadRequest)?;
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 3 {
        return Err(ReadError::BadRequest);
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ReadError::BadRequest);
    }
    if !target.starts_with('/')
        || target.len() > MAX_TARGET_BYTES
        || target.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ReadError::BadRequest);
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(ReadError::BadRequest);
    }
    Ok((method.to_string(), target.to_string()))
}

/// 解析 `Content-Length` 的值：只接受纯十进制数字。
fn parse_content_length(value: &str) -> Result<usize, ReadError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReadError::BadRequest);
    }
    value.parse::<usize>().map_err(|_| ReadError::BadRequest)
}

/// 读一个请求。
///
/// 先用 `take` 给头部封顶再套一层 `BufReader`：单行再长也只会读到 `MAX_HEADER_BYTES + 1` 字节。
/// 头读完后再把限额抬到请求体长度，从同一个 reader 里精确读体，不会丢掉预读的字节。
pub fn read_request(r: &mut impl BufRead) -> Result<Request, ReadError> {
    let mut reader = BufReader::new(r.take(MAX_HEADER_BYTES as u64 + 1));
    let mut total = 0usize;
    let mut line = String::new();

    if !read_crlf_line(&mut reader, &mut line, &mut total)? {
        return Err(ReadError::BadRequest);
    }
    let (method, target) = parse_request_line(&line)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut has_expect = false;
    loop {
        if !read_crlf_line(&mut reader, &mut line, &mut total)? {
            return Err(ReadError::BadRequest);
        }
        let text = &line[..line.len() - 2];
        if text.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err(ReadError::HeadersTooLarge);
        }
        let Some((name, value)) = text.split_once(':') else {
            return Err(ReadError::BadRequest);
        };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(ReadError::BadRequest);
        }
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" => has_transfer_encoding = true,
            // 带 Expect 的请求一律不接：这里没法先回 interim 响应
            "expect" => has_expect = true,
            "content-length" => {
                let parsed = parse_content_length(value)?;
                if content_length.is_some() {
                    return Err(ReadError::BadRequest);
                }
                content_length = Some(parsed);
            }
            "authorization" | "mcp-session-id" => {
                if headers.iter().any(|(k, _): &(String, String)| k.eq_ignore_ascii_case(name)) {
                    return Err(ReadError::BadRequest);
                }
            }
            _ => {}
        }
        headers.push((name.to_string(), value.to_string()));
    }

    if has_expect {
        return Err(ReadError::BadRequest);
    }
    if has_transfer_encoding {
        return Err(ReadError::LengthRequired);
    }
    let len = match content_length {
        Some(n) => n,
        None if method == "POST" => return Err(ReadError::LengthRequired),
        None => 0,
    };
    if len > MAX_BODY_BYTES {
        return Err(ReadError::PayloadTooLarge);
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.get_mut().set_limit(len as u64);
        reader.read_exact(&mut body).map_err(ReadError::Io)?;
    }

    Ok(Request {
        method,
        target,
        headers,
        body,
    })
}

/// 只带 `{"error":"<code>"}` 的错误响应。
fn error_response(status: u16, code: &str) -> Response {
    Response::json(status, &json!({ "error": code }))
}

fn method_not_allowed(allow: &str) -> Response {
    let mut resp = error_response(405, "method_not_allowed");
    resp.headers.push(("Allow".to_string(), allow.to_string()));
    resp
}

/// 路由：`/healthz` 免令牌，`/mcp` 先鉴权再进 MCP 层，其余一律 404。
fn route(app: &App, req: &Request) -> Response {
    if req.target == "/healthz" {
        return if req.method == "GET" {
            Response::json(
                200,
                &json!({ "status": "ok", "service": "rongos-toolsvc", "version": crate::VERSION }),
            )
        } else {
            method_not_allowed("GET")
        };
    }
    if req.target != "/mcp" {
        return error_response(404, "not_found");
    }
    let scope = auth::bearer_token(req.header("authorization")).and_then(|token| {
        if auth::constant_time_eq(token, &app.token) {
            Some(String::new())
        } else {
            app.catalog.as_ref()?.authenticate(token)
        }
    });
    let Some(scope) = scope else {
        return error_response(401, "unauthorized");
    };
    let session = req.header("mcp-session-id");
    match req.method.as_str() {
        "POST" => mcp::scoped_post(app, &scope, session, &req.body, Instant::now()),
        "DELETE" => mcp::scoped_delete(app, &scope, session),
        _ => method_not_allowed("POST, DELETE"),
    }
}

/// 处理一条连接：读请求 → 路由 → 写响应。
pub fn handle_connection<R: BufRead, W: Write>(r: &mut R, w: &mut W, app: &App) -> std::io::Result<()> {
    let response = match read_request(r) {
        Ok(req) => route(app, &req),
        Err(ReadError::Io(e)) => return Err(e),
        Err(ReadError::BadRequest) => error_response(400, "bad_request"),
        Err(ReadError::LengthRequired) => error_response(411, "length_required"),
        Err(ReadError::PayloadTooLarge) => error_response(413, "payload_too_large"),
        Err(ReadError::HeadersTooLarge) => error_response(431, "request_header_fields_too_large"),
    };
    response.write_to(w)
}

/// 连接线程结束时把活跃连接数减一。
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// accept 循环：每条连接一个线程，超过 `MAX_CONNECTIONS` 时直接回 503 并关闭。
pub fn serve(listener: TcpListener, app: Arc<App>) -> std::io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            // 单次 accept 失败（比如 fd 用完）不该让服务退出；睡一会儿免得空转
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if active.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
            let mut stream = stream;
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let _ = error_response(503, "busy").write_to(&mut stream);
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let app = Arc::clone(&app);
        let active_for_thread = Arc::clone(&active);
        let spawned = std::thread::Builder::new().spawn(move || {
            let _guard = ActiveGuard(active_for_thread);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            let mut reader = BufReader::new(&stream);
            let mut writer = &stream;
            let _ = handle_connection(&mut reader, &mut writer, &app);
        });
        if spawned.is_err() {
            active.fetch_sub(1, Ordering::SeqCst);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const TOKEN: &str = "tok";

    fn app() -> App {
        App::new(TOKEN.to_string())
    }

    /// 把写出的响应字节拆成状态码、响应头与响应体。
    fn parse_response(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("响应里应有空行");
        let head = String::from_utf8(raw[..split].to_vec()).expect("响应头是 UTF-8");
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("状态行里应有状态码");
        let headers = lines
            .map(|line| {
                let (name, value) = line.split_once(": ").expect("响应头格式应为 name: value");
                (name.to_string(), value.to_string())
            })
            .collect();
        (status, headers, raw[split + 4..].to_vec())
    }

    /// 把原始请求喂给 `handle_connection`，返回状态码、响应头与响应体。
    fn run(raw: &str, app: &App) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes().to_vec()));
        let mut out = Vec::new();
        handle_connection(&mut reader, &mut out, app).expect("处理请求不应出错");
        parse_response(&out)
    }

    fn body_json(body: &[u8]) -> Value {
        serde_json::from_slice(body).expect("响应体是 JSON")
    }

    fn header<'r>(headers: &'r [(String, String)], name: &str) -> Option<&'r str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    const INITIALIZE: &str =
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#;

    #[test]
    fn parses_post_with_body_and_headers() {
        let raw = concat!(
            "POST /mcp HTTP/1.1\r\n",
            "Host: toolsvc.invalid\r\n",
            "Content-Length: 7\r\n",
            "Authorization: Bearer tok\r\n",
            "\r\n",
            r#"{"a":1}"#
        );
        let mut reader = BufReader::new(Cursor::new(raw.as_bytes().to_vec()));
        let req = read_request(&mut reader).expect("合法请求应解析成功");
        assert_eq!(req.method, "POST");
        assert_eq!(req.target, "/mcp");
        // 名字不区分大小写
        assert_eq!(req.header("content-length"), Some("7"));
        assert_eq!(req.header("AUTHORIZATION"), Some("Bearer tok"));
        assert_eq!(req.header("host"), Some("toolsvc.invalid"));
        assert_eq!(req.header("x-missing"), None);
        assert_eq!(req.body, br#"{"a":1}"#.to_vec());

        // 请求体比头部上限还大：头读完后限额要抬到体长度，体不能被截断
        let body = vec![b'x'; 4 * MAX_HEADER_BYTES];
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut raw = raw.into_bytes();
        raw.extend_from_slice(&body);
        let mut reader = BufReader::new(Cursor::new(raw));
        let req = read_request(&mut reader).expect("大请求体应解析成功");
        assert_eq!(req.body, body);
    }

    #[test]
    fn rejects_duplicate_content_length() {
        let raw = "POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        let (status, _, body) = run(raw, &app());
        assert_eq!(status, 400);
        assert_eq!(body_json(&body), json!({ "error": "bad_request" }));
    }

    #[test]
    fn rejects_transfer_encoding_with_411() {
        let raw = "POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\nTransfer-Encoding: chunked\r\n\r\n";
        let (status, _, body) = run(raw, &app());
        assert_eq!(status, 411);
        assert_eq!(body_json(&body), json!({ "error": "length_required" }));
    }

    #[test]
    fn rejects_oversized_body_with_413() {
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let (status, _, body) = run(&raw, &app());
        assert_eq!(status, 413);
        assert_eq!(body_json(&body), json!({ "error": "payload_too_large" }));
    }

    #[test]
    fn rejects_oversized_headers_with_431() {
        let big = "x".repeat(MAX_HEADER_BYTES);
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\nX-Big: {big}\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let (status, _, body) = run(&raw, &app());
        assert_eq!(status, 431);
        assert_eq!(
            body_json(&body),
            json!({ "error": "request_header_fields_too_large" })
        );
    }

    #[test]
    fn rejects_bad_request_line_with_400() {
        for line in [
            "GET /healthz HTTP/2.0",
            "get /healthz HTTP/1.1",
            "GET healthz HTTP/1.1",
            "GET /healthz",
            "GET  /healthz HTTP/1.1",
            "GET /healthz HTTP/1.1 ",
        ] {
            let raw = format!("{line}\r\n\r\n");
            let (status, _, body) = run(&raw, &app());
            assert_eq!(status, 400, "请求行 {line:?} 应被拒");
            assert_eq!(body_json(&body), json!({ "error": "bad_request" }), "{line:?}");
        }
    }

    #[test]
    fn post_without_content_length_is_411() {
        let raw = format!("POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\n\r\n{INITIALIZE}");
        let (status, _, body) = run(&raw, &app());
        assert_eq!(status, 411);
        assert_eq!(body_json(&body), json!({ "error": "length_required" }));
    }

    #[test]
    fn expect_100_continue_is_rejected() {
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nAuthorization: Bearer tok\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n{INITIALIZE}",
            INITIALIZE.len()
        );
        let (status, _, body) = run(&raw, &app());
        assert_eq!(status, 400);
        assert_eq!(body_json(&body), json!({ "error": "bad_request" }));
    }

    #[test]
    fn healthz_needs_no_token() {
        let raw = "GET /healthz HTTP/1.1\r\nHost: toolsvc.invalid\r\n\r\n";
        let (status, _, body) = run(raw, &app());
        assert_eq!(status, 200);
        assert_eq!(
            body_json(&body),
            json!({ "status": "ok", "service": "rongos-toolsvc", "version": "0.3.0" })
        );
    }

    #[test]
    fn mcp_requires_bearer() {
        let raw = |authorization: &str| {
            format!(
                "POST /mcp HTTP/1.1\r\n{authorization}Content-Length: {}\r\n\r\n{INITIALIZE}",
                INITIALIZE.len()
            )
        };

        // 没有 Authorization 头
        let (status, _, body) = run(&raw(""), &app());
        assert_eq!(status, 401);
        assert_eq!(body_json(&body), json!({ "error": "unauthorized" }));

        // 令牌不对
        let (status, _, body) = run(&raw("Authorization: Bearer nope\r\n"), &app());
        assert_eq!(status, 401);
        assert_eq!(body_json(&body), json!({ "error": "unauthorized" }));

        // 令牌对了才进得到 MCP 层
        let (status, headers, body) = run(&raw(&format!("Authorization: Bearer {TOKEN}\r\n")), &app());
        assert_eq!(status, 200);
        let session = header(&headers, "mcp-session-id").expect("initialize 应带会话号");
        assert_eq!(session.len(), 32);
        let body = body_json(&body);
        assert_eq!(body["result"]["serverInfo"]["name"], json!("rongos-toolsvc"));
        assert!(!body.to_string().contains(TOKEN), "响应里不得出现令牌原文");
    }

    #[test]
    fn unknown_path_is_404() {
        for target in ["/nope", "/mcp/extra", "/mcp?x=1"] {
            let raw = format!("GET {target} HTTP/1.1\r\n\r\n");
            let (status, _, body) = run(&raw, &app());
            assert_eq!(status, 404, "{target} 应是 404");
            assert_eq!(body_json(&body), json!({ "error": "not_found" }), "{target}");
        }
    }

    #[test]
    fn get_mcp_is_405() {
        let raw = format!("GET /mcp HTTP/1.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n");
        let (status, headers, body) = run(&raw, &app());
        assert_eq!(status, 405);
        assert_eq!(body_json(&body), json!({ "error": "method_not_allowed" }));
        assert_eq!(header(&headers, "allow"), Some("POST, DELETE"));
    }

    #[test]
    fn response_has_content_length_and_close() {
        let body = r#"{"a":1}"#;
        let mut out = Vec::new();
        Response::json(200, &json!({ "a": 1 }))
            .write_to(&mut out)
            .expect("写出不应出错");
        let text = String::from_utf8(out).expect("响应是 UTF-8");
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Type: application/json\r\n"), "{text}");
        assert!(text.contains(&format!("Content-Length: {}\r\n", body.len())), "{text}");
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(text.ends_with(&format!("\r\n\r\n{body}")), "{text}");
    }

    #[test]
    fn no_content_response_has_no_content_length() {
        // 202：空响应体，Content-Length 为 0
        let mut out = Vec::new();
        Response::empty(202).write_to(&mut out).expect("写出不应出错");
        let text = String::from_utf8(out).expect("响应是 UTF-8");
        assert_eq!(
            text,
            "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );

        // 204：RFC 7230 不许带 Content-Length
        let mut out = Vec::new();
        Response::empty(204).write_to(&mut out).expect("写出不应出错");
        let text = String::from_utf8(out).expect("响应是 UTF-8");
        assert_eq!(text, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        assert!(!text.to_ascii_lowercase().contains("content-length"), "{text}");
    }
}
