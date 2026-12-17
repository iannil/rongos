//! 五态 MCP Server：`rongos-mcp-tools`
//! 完整实现 MCP JSON-RPC 2.0 (initialize / notifications/initialized / tools/list / tools/call)。
//! 不执行任何子进程：宿主侧没有命令执行能力，测试由 worker 在沙箱内用 run_cmd 完成。
//! 1. 项目管理态 (kb.docs):       kb_search（全文检索）
//! 2. 架构设计态 (arch.model):    arch_validate（4A 章节与 Mermaid 语法校验）
//! 3. 开发构建态 (sec.scan):      secret_scan（硬编码密钥/私钥扫描）
//! 4. 运行维护态 (obs.telemetry): health_probe（HTTP /healthz /metrics 探测）
//! 5. 嵌入式分厂 (emb.sim):       emb_package_firmware（ELF 校验与 A/B 固件打包）

use factory_toolbus::pathconf::confine_path;
use factory_toolbus::sha256::sha256_hex;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn send(val: &Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{val}");
    let _ = out.flush();
}

/// 收集 root 下的普通文件，不跟随符号链接，不进入隐藏目录与常见构建目录。
fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, max_files: usize) {
    if out.len() >= max_files {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        if out.len() >= max_files {
            break;
        }
        let Ok(ft) = entry.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('.') || s == "target" || s == "node_modules" {
            continue;
        }
        let p = entry.path();
        if ft.is_dir() {
            collect_files(&p, out, max_files);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

fn tool_kb_search(root: &Path, args: &Value) -> Value {
    let query = args.get("query").and_then(Value::as_str).unwrap_or("");
    let q_low = query.to_lowercase();
    let mut files = Vec::new();
    collect_files(root, &mut files, 500);
    let mut hits = Vec::new();
    for f in files {
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "md" | "txt" | "toml" | "json" | "rs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for (idx, line) in text.lines().enumerate() {
            if q_low.is_empty() || line.to_lowercase().contains(&q_low) {
                let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy();
                hits.push(json!({
                    "file": rel,
                    "line": idx + 1,
                    "snippet": line.chars().take(160).collect::<String>(),
                }));
                if hits.len() >= 50 {
                    break;
                }
            }
        }
        if hits.len() >= 50 {
            break;
        }
    }
    json!({ "query": query, "count": hits.len(), "hits": hits })
}

fn tool_arch_validate(root: &Path, args: &Value) -> Value {
    let rel = args.get("path").and_then(Value::as_str).unwrap_or("");
    let target = match confine_path(root, rel) {
        Ok(p) => p,
        Err(e) => return json!({ "passed": false, "violations": [format!("路径被拒绝: {e}")] }),
    };
    let Ok(text) = std::fs::read_to_string(&target) else {
        return json!({ "passed": false, "violations": [format!("无法读取架构文档: {rel}")] });
    };
    let mut violations = Vec::new();
    let required_sections = ["架构", "边界", "接口"];
    for sec in required_sections {
        if !text.contains(sec) {
            violations.push(format!("缺少必填架构要素关键词: {sec}"));
        }
    }
    // 检查 Mermaid 代码块闭合
    let fence_count = text.lines().filter(|l| l.trim_start().starts_with("```")).count();
    if fence_count % 2 != 0 {
        violations.push("存在未闭合的 Markdown/Mermaid 代码块 (```)".to_string());
    }
    json!({
        "path": rel,
        "passed": violations.is_empty(),
        "violations": violations,
    })
}

fn tool_secret_scan(root: &Path, _args: &Value) -> Value {
    let patterns = [
        ("openai_or_api_key", "sk-"),
        ("aws_access_key", "AKIA"),
        ("private_key_pem", "BEGIN PRIVATE KEY"),
        ("rsa_private_key", "BEGIN RSA PRIVATE KEY"),
    ];
    let mut files = Vec::new();
    collect_files(root, &mut files, 500);
    let mut findings = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else { continue };
        for (idx, line) in text.lines().enumerate() {
            for (rule, pat) in patterns {
                if line.contains(pat) {
                    let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy();
                    findings.push(json!({
                        "rule": rule,
                        "file": rel,
                        "line": idx + 1,
                    }));
                }
            }
        }
    }
    json!({
        "clean": findings.is_empty(),
        "findings_count": findings.len(),
        "findings": findings,
    })
}

fn tool_health_probe(args: &Value) -> Value {
    let url = args
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("http://127.0.0.1:9110/healthz");
    let start = Instant::now();
    let agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .build()
        .new_agent();
    match agent.get(url).call() {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let body = resp.body_mut().read_to_string().unwrap_or_default();
            json!({
                "healthy": (200..300).contains(&status),
                "url": url,
                "status": status,
                "latency_ms": start.elapsed().as_millis() as u64,
                "preview": body.chars().take(512).collect::<String>(),
            })
        }
        Err(e) => json!({
            "healthy": false,
            "url": url,
            "latency_ms": start.elapsed().as_millis() as u64,
            "error": e.to_string(),
        }),
    }
}

fn tool_emb_package_firmware(root: &Path, args: &Value) -> Value {
    let bin_arg = args.get("binary_path").and_then(Value::as_str).unwrap_or("");
    let out_arg = args.get("output_dir").and_then(Value::as_str).unwrap_or("firmware-out");
    let src = match confine_path(root, bin_arg) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": format!("binary_path 被拒绝: {e}") }),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return json!({ "ok": false, "error": format!("output_dir 被拒绝: {e}") }),
    };
    let Ok(bytes) = std::fs::read(&src) else {
        return json!({ "ok": false, "error": format!("无法读取嵌入式产物: {bin_arg}") });
    };
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return json!({ "ok": false, "error": format!("产物非合法 ELF 二进制: {bin_arg}") });
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let arch = match e_machine {
        183 => "aarch64",
        62 => "x86_64",
        other => {
            return json!({ "ok": false, "error": format!("不支持的 ELF 架构号 e_machine={other}") });
        }
    };
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return json!({ "ok": false, "error": format!("创建固件输出目录失败: {e}") });
    }
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("payload.bin");
    let dst_bin = out_dir.join(fname);
    if let Err(e) = std::fs::copy(&src, &dst_bin) {
        return json!({ "ok": false, "error": format!("拷贝固件载荷失败: {e}") });
    }
    let sha_line = format!("{}  {}", sha256_hex(&bytes), fname);
    let _ = std::fs::write(out_dir.join("SHA256SUMS"), format!("{sha_line}\n"));
    let ab_meta = json!({
        "arch": arch,
        "payload": fname,
        "size_bytes": bytes.len(),
        "active_slot": "A",
        "fallback_slot": "B",
        "rollback_max_failures": 3,
    });
    let _ = std::fs::write(
        out_dir.join("ab-slot.json"),
        serde_json::to_string_pretty(&ab_meta).unwrap_or_default(),
    );
    json!({
        "ok": true,
        "arch": arch,
        "output_dir": out_dir,
        "size_bytes": bytes.len(),
        "sha256": sha_line,
    })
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
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else { continue };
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
                            "serverInfo": { "name": "rongos-mcp-tools", "version": "0.2.0" }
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
                                    "name": "kb_search",
                                    "description": "Full-text search in knowledge base",
                                    "inputSchema": {
                                        "type": "object", "required": ["query"], "additionalProperties": false,
                                        "properties": { "query": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "arch_validate",
                                    "description": "Validate 4A architecture spec & Mermaid fences",
                                    "inputSchema": {
                                        "type": "object", "required": ["path"], "additionalProperties": false,
                                        "properties": { "path": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "secret_scan",
                                    "description": "Scan repository for hardcoded secrets/keys",
                                    "inputSchema": { "type": "object", "additionalProperties": false, "properties": {} }
                                },
                                {
                                    "name": "health_probe",
                                    "description": "Probe HTTP /healthz or /metrics endpoint",
                                    "inputSchema": {
                                        "type": "object", "required": ["url"], "additionalProperties": false,
                                        "properties": { "url": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "emb_package_firmware",
                                    "description": "Validate ELF arch & package A/B firmware with SHA256SUMS",
                                    "inputSchema": {
                                        "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                                        "properties": {
                                            "binary_path": { "type": "string" },
                                            "output_dir": { "type": "string" }
                                        }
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
                    let payload = match (name, root.as_deref()) {
                        ("kb_search", Some(root)) => tool_kb_search(root, &arguments),
                        ("arch_validate", Some(root)) => tool_arch_validate(root, &arguments),
                        ("secret_scan", Some(root)) => tool_secret_scan(root, &arguments),
                        ("emb_package_firmware", Some(root)) => tool_emb_package_firmware(root, &arguments),
                        ("health_probe", _) => tool_health_probe(&arguments),
                        ("kb_search" | "arch_validate" | "secret_scan" | "emb_package_firmware", None) => {
                            json!({ "error": "缺少 --root" })
                        }
                        (other, _) => json!({ "error": format!("unknown tool: {other}") }),
                    };
                    send(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": payload,
                    }));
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
