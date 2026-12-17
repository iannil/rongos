//! MCP JSON-RPC 2.0 stdio Server：`mcp-fs-git`
//! 完整实现 initialize / notifications/initialized / tools/list / tools/call，
//! 只提供受控根目录下的文件检索（repo_search），不执行任何子进程。

use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

fn send(val: &Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{val}");
    let _ = out.flush();
}

/// 只读 root 下的普通文件，跳过目录与符号链接。
fn tool_repo_search(root: &Path, args: &Value) -> Value {
    let pattern = args.get("pattern").and_then(Value::as_str).unwrap_or("");
    let mut hits = Vec::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() {
                continue;
            }
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                if pattern.is_empty() || text.contains(pattern) {
                    hits.push(json!({
                        "file": entry.file_name().to_string_lossy(),
                        "bytes": text.len(),
                    }));
                }
            }
        }
    }
    json!({
        "content": [{
            "type": "text",
            "text": serde_json::to_string(&json!({ "repo": root, "pattern": pattern, "hits": hits })).unwrap_or_default()
        }]
    })
}

fn handle_tool_call(root: Option<&Path>, name: &str, args: &Value) -> Value {
    match (name, root) {
        ("repo_search", Some(root)) => tool_repo_search(root, args),
        ("repo_search", None) => json!({ "error": "缺少 --root" }),
        (other, _) => json!({
            "isError": true,
            "content": [{ "type": "text", "text": format!("unknown tool: {other}") }]
        }),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root: Option<PathBuf> = args
        .windows(2)
        .find(|w| w[0] == "--root")
        .map(|w| PathBuf::from(&w[1]));

    let stdin = io::stdin();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned();

        match method {
            "initialize" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "rongos-mcp-fs-git", "version": "0.2.0" }
                        }
                    }));
                }
            }
            "notifications/initialized" => {}
            "tools/list" => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [
                                {
                                    "name": "repo_search",
                                    "description": "Search files in the controlled root",
                                    "inputSchema": {
                                        "type": "object", "required": ["pattern"], "additionalProperties": false,
                                        "properties": { "pattern": { "type": "string" } }
                                    }
                                }
                            ]
                        }
                    }));
                }
            }
            "tools/call" => {
                if let Some(id) = id {
                    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
                    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                    let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                    let result = handle_tool_call(root.as_deref(), name, &arguments);
                    send(&json!({ "jsonrpc": "2.0", "id": id, "result": result }));
                }
            }
            _ => {
                if let Some(id) = id {
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("method not found: {method}") }
                    }));
                }
            }
        }
    }
}
