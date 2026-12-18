//! 本测试把客户端核心发出的请求字节直接喂给服务端处理器，再把服务端写出的响应字节喂回客户端解析器；
//! 不建立 TCP 连接，也不打开任何监听端口。

use factory_toolbus::mcp_http::{HttpRequest, HttpResponse, HttpTransport, McpHttpClient, TransportError};
use factory_toolbus::proxy::ToolExecError;
use rongos_toolsvc::kb::{Kb, KbTool, Limits};
use rongos_toolsvc::mcp::{Tool, ToolSpec};
use rongos_toolsvc::{http, App};
use serde_json::{json, Value};
use std::io::{BufReader, Cursor, Write};
use std::sync::Arc;
use std::time::Duration;

const URL: &str = "http://toolsvc.invalid/mcp";
const TOKEN: &str = "tok";

/// 测试用的工具：`text == "boom"` 时返回错误，否则回显。
struct EchoTool;

impl Tool for EchoTool {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "echo",
            description: "回显传入的 text",
            input_schema: json!({
                "type": "object",
                "required": ["text"],
                "additionalProperties": false,
                "properties": { "text": { "type": "string" } }
            }),
        }
    }

    fn call(&self, arguments: &Value) -> Result<Value, String> {
        let text = arguments.get("text").and_then(Value::as_str).unwrap_or_default();
        if text == "boom" {
            return Err("echo failed".to_string());
        }
        Ok(json!({ "echo": text }))
    }
}

/// 取 URL 里的路径部分。
fn path_of(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    match rest.find('/') {
        Some(i) => &rest[i..],
        None => "/",
    }
}

/// 把服务端写出的响应字节解析成客户端要的 status / headers / body。
fn parse_response(raw: &[u8]) -> Result<HttpResponse, TransportError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| TransportError::Other("服务端响应里没有空行".to_string()))?;
    let head = String::from_utf8(raw[..split].to_vec())
        .map_err(|e| TransportError::Other(format!("服务端响应头不是 UTF-8: {e}")))?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| TransportError::Other("服务端状态行里没有状态码".to_string()))?;
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| TransportError::Other(format!("服务端响应头格式不对: {line}")))?;
        // 客户端约定头名字一律小写
        headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(HttpResponse {
        status,
        headers,
        body: Box::new(Cursor::new(raw[split + 4..].to_vec())),
    })
}

/// 内存里的"网络"：每个请求都直接走一遍服务端的连接处理器。
struct LoopbackTransport {
    app: Arc<App>,
}

impl HttpTransport for LoopbackTransport {
    fn send(&self, req: HttpRequest, _timeout: Duration) -> Result<HttpResponse, TransportError> {
        let mut raw = Vec::new();
        write!(raw, "{} {} HTTP/1.1\r\n", req.method, path_of(&req.url))
            .map_err(|e| TransportError::Other(format!("拼请求失败: {e}")))?;
        for (name, value) in &req.headers {
            write!(raw, "{name}: {value}\r\n")
                .map_err(|e| TransportError::Other(format!("拼请求失败: {e}")))?;
        }
        // 客户端的 DELETE 不带请求体，也就没有 Content-Length
        if req.method == "POST" {
            write!(raw, "Content-Length: {}\r\n", req.body.len())
                .map_err(|e| TransportError::Other(format!("拼请求失败: {e}")))?;
        }
        raw.extend_from_slice(b"\r\n");
        raw.extend_from_slice(&req.body);

        let mut reader = BufReader::new(Cursor::new(raw));
        let mut out = Vec::new();
        http::handle_connection(&mut reader, &mut out, &self.app)
            .map_err(|e| TransportError::Other(format!("服务端处理失败: {e}")))?;
        parse_response(&out)
    }
}

fn fixture() -> (Arc<App>, McpHttpClient<LoopbackTransport>) {
    let app = Arc::new(App::new(TOKEN.to_string()).with_tool(Box::new(EchoTool)));
    let client = McpHttpClient::new(LoopbackTransport {
        app: Arc::clone(&app),
    });
    (app, client)
}

#[test]
fn client_and_server_complete_a_full_session_in_memory() {
    let (app, client) = fixture();
    let result = client
        .call_tool(URL, Some(TOKEN), "echo", &json!({ "text": "hi" }), Duration::from_secs(5))
        .expect("调用应成功");
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text 应是字符串");
    let payload: Value = serde_json::from_str(text).expect("text 应是 JSON");
    assert_eq!(payload, json!({ "echo": "hi" }));
    assert_eq!(result["isError"], json!(false));
    assert_eq!(app.sessions.len(), 0, "客户端发的 DELETE 应结束会话");
}

#[test]
fn client_sees_tool_errors_as_tool_errors() {
    let (_app, client) = fixture();
    match client.call_tool(URL, Some(TOKEN), "echo", &json!({ "text": "boom" }), Duration::from_secs(5)) {
        Err(ToolExecError::Tool(message)) => assert!(message.contains("echo failed"), "{message}"),
        other => panic!("工具错误应转成 ToolExecError::Tool: {other:?}"),
    }
}

#[test]
fn probe_lists_registered_tools() {
    let (app, client) = fixture();
    let (name, tools) = client
        .probe(URL, Some(TOKEN), Duration::from_secs(5))
        .expect("探活应成功");
    assert_eq!(name, "rongos-toolsvc");
    assert_eq!(tools, ["echo".to_string()].into_iter().collect());
    assert_eq!(app.sessions.len(), 0, "探活结束后会话也应被回收");
}

#[test]
fn kb_search_over_the_wire_returns_ranked_hits() {
    let base = std::env::temp_dir().join(format!("rongos-kb-wire-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    let index = base.join("index");
    std::fs::create_dir_all(&root).expect("建 root");
    std::fs::create_dir_all(&index).expect("建 index");
    std::fs::write(root.join("policy.md"), "Agents run with zero egress by default.\n").expect("写文档");
    std::fs::write(root.join("notes.md"), "The build uses a pinned toolchain.\n").expect("写文档");

    let kb = Arc::new(Kb::open(&root, &index, Limits::default()).expect("打开知识库"));
    let app = Arc::new(App::new(TOKEN.to_string()).with_tool(Box::new(KbTool::new(kb))));
    let client = McpHttpClient::new(LoopbackTransport {
        app: Arc::clone(&app),
    });

    let result = client
        .call_tool(
            URL,
            Some(TOKEN),
            "kb_search",
            &json!({ "query": "zero egress", "top_k": 5 }),
            Duration::from_secs(5),
        )
        .expect("调用应成功");
    assert_eq!(result["isError"], json!(false));
    let text = result["content"][0]["text"]
        .as_str()
        .expect("content[0].text 应是字符串");
    let payload: Value = serde_json::from_str(text).expect("text 应是 JSON");
    assert_eq!(payload["hits"][0]["path"], json!("policy.md"));
    assert_eq!(payload["hits"][0]["matched_terms"], json!(2));
    assert_eq!(payload["total_docs"], json!(2));
    let revision = payload["index_revision"]
        .as_str()
        .expect("index_revision 应是字符串");
    assert_eq!(revision.len(), 64);
    assert!(revision.chars().all(|c| c.is_ascii_hexdigit()));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn client_without_bearer_is_rejected() {
    let (_app, client) = fixture();
    match client.call_tool(URL, None, "echo", &json!({ "text": "hi" }), Duration::from_secs(5)) {
        Err(ToolExecError::Tool(message)) => {
            assert!(message.contains("401"), "{message}");
            assert!(!message.contains(TOKEN), "错误信息里不得出现令牌原文: {message}");
        }
        other => panic!("没带令牌必须被拒: {other:?}"),
    }
}
