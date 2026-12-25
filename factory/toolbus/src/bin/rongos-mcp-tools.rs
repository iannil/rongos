//! MCP Server：`rongos-mcp-tools`
//! 完整实现 MCP JSON-RPC 2.0 (initialize / notifications/initialized / tools/list / tools/call)。
//! 不执行任何子进程：宿主侧没有命令执行能力，测试由 worker 在沙箱内用 run_cmd 完成。
//! 1. 项目管理态 (kb.docs):           kb_search（全文检索）
//! 2. 架构设计态 (arch.model):        arch_validate（4A 章节与 Mermaid 语法校验）
//! 3. 开发构建态 (sec.scan):          secret_scan（硬编码密钥/私钥扫描）
//! 4. 运行维护态 (obs.telemetry):     health_probe（HTTP /healthz /metrics 探测）
//! 5. 嵌入式分厂 (emb.sim):           emb_package_firmware（ELF 校验与 A/B 固件打包）
//! 6. 嵌入式分厂 (emb.model):         emb_model_codegen（模型生成与元素映射）
//! 7. 嵌入式分厂 (emb.cross_compile): emb_cross_compile_record（交叉编译记录与目标架构校验）
//! 8. 嵌入式分厂 (emb.simulate):      emb_simulate_record（仿真执行记录）
//! 9. 嵌入式分厂 (emb.hil):           emb_board_test_record（授权试验板单元与集成验收记录）
//! 10. 五类 MCP 适配 (mcp.requirement/component/pipeline/test/task):
//!     mcp_requirement_list / mcp_component_inspect / mcp_pipeline_status / mcp_test_report / mcp_task_list

use factory_toolbus::pathconf::confine_path;
use factory_toolbus::sha256::sha256_hex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const GENERATOR_VENDOR: &str = "rongos";
const GENERATOR_TOOL_ID: &str = "rongos-mcp-tools";
const GENERATOR_VERSION: &str = env!("CARGO_PKG_VERSION");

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

fn fail(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into() })
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

fn required_str<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    match args.get(name).and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(format!("缺少或非法参数: {name}")),
    }
}

fn check_nonempty_max(name: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} 不能为空"));
    }
    if value.len() > max {
        return Err(format!("{name} 超过 {max} 字节上限"));
    }
    Ok(())
}

/// 与 `factory_core::ids::is_safe_id(_, 64)` 同一规则：首字节 `[a-z0-9]`，其余 `[a-z0-9._-]`，
/// 不含 `..`，长度 1..=64。
fn is_safe_generated_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 64 {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    if !b[1..]
        .iter()
        .copied()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
    {
        return false;
    }
    !s.contains("..")
}

fn valid_board_serial(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 || s.contains("..") {
        return false;
    }
    b.iter()
        .copied()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn elf_arch_of(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return None;
    }
    match u16::from_le_bytes([bytes[18], bytes[19]]) {
        183 => Some("aarch64"),
        62 => Some("x86_64"),
        _ => None,
    }
}

fn tool_emb_model_codegen(root: &Path, args: &Value) -> Value {
    let model_arg = match required_str(args, "model_path") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let out_arg = match required_str(args, "output_dir") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let src = match confine_path(root, model_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("model_path 被拒绝: {e}")),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("output_dir 被拒绝: {e}")),
    };
    let bytes = match std::fs::read(&src) {
        Ok(b) => b,
        Err(e) => return fail(format!("模型文件非法: 无法读取 {model_arg}: {e}")),
    };
    let parsed: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return fail(format!("模型文件非法: JSON 解析失败: {e}")),
    };
    let Some(obj) = parsed.as_object() else {
        return fail("模型文件非法: 顶层必须是 JSON 对象");
    };
    let Some(elements) = obj.get("elements").and_then(Value::as_array) else {
        return fail("模型文件非法: elements 必须是数组");
    };
    if elements.is_empty() {
        return fail("模型文件非法: elements 不能为空");
    }
    let mut entries: Vec<(String, String)> = Vec::with_capacity(elements.len());
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for element in elements {
        let Some(obj) = element.as_object() else {
            return fail("模型文件非法: 元素必须是 JSON 对象");
        };
        let Some(id) = obj.get("id").and_then(Value::as_str) else {
            return fail("模型文件非法: 元素缺少字符串 id");
        };
        let Some(kind) = obj.get("kind").and_then(Value::as_str) else {
            return fail("模型文件非法: 元素缺少字符串 kind");
        };
        if !is_safe_generated_id(id) {
            return fail(format!("模型文件非法: 元素 id 非法: {id:?}"));
        }
        if !is_safe_generated_id(kind) {
            return fail(format!("模型文件非法: 元素 kind 非法: {kind:?}"));
        }
        if !seen.insert(id.to_string()) {
            return fail(format!("模型文件非法: 元素 id 重复: {id}"));
        }
        entries.push((id.to_string(), kind.to_string()));
    }
    let model_digest = sha256_digest(&bytes);
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return fail(format!("创建输出目录失败: {e}"));
    }
    let mut written: Vec<String> = Vec::new();
    let mut unchanged: Vec<String> = Vec::new();
    let mut element_map: BTreeMap<String, Value> = BTreeMap::new();
    for (id, kind) in &entries {
        let content = format!(
            "// generated from model element {id} (kind {kind})\npub const ELEMENT_ID: &str = \"{id}\";\npub const ELEMENT_KIND: &str = \"{kind}\";\n"
        );
        let file = format!("{id}.rs");
        element_map.insert(
            id.clone(),
            json!({
                "file": file,
                "kind": kind,
                "digest": sha256_digest(content.as_bytes()),
            }),
        );
        let target = out_dir.join(&file);
        let same = std::fs::read(&target)
            .map(|read_back: Vec<u8>| read_back == content.as_bytes())
            .unwrap_or(false);
        if same {
            unchanged.push(id.clone());
        } else {
            if let Err(e) = std::fs::write(&target, content.as_bytes()) {
                return fail(format!("写入生成代码失败 {file}: {e}"));
            }
            written.push(id.clone());
        }
    }
    let generator = json!({
        "vendor": GENERATOR_VENDOR,
        "tool_id": GENERATOR_TOOL_ID,
        "version": GENERATOR_VERSION,
    });
    let model_map = json!({
        "model_digest": model_digest.clone(),
        "generator": generator.clone(),
        "elements": element_map,
    });
    let model_map_bytes = match serde_json::to_string_pretty(&model_map) {
        Ok(text) => text.into_bytes(),
        Err(e) => return fail(format!("序列化模型映射失败: {e}")),
    };
    let model_map_digest = sha256_digest(&model_map_bytes);
    let map_path = out_dir.join("model-map.json");
    let map_same = std::fs::read(&map_path)
        .map(|read_back: Vec<u8>| read_back == model_map_bytes)
        .unwrap_or(false);
    if !map_same {
        if let Err(e) = std::fs::write(&map_path, &model_map_bytes) {
            return fail(format!("写入模型映射失败: {e}"));
        }
    }
    json!({
        "ok": true,
        "model_digest": model_digest,
        "model_map_digest": model_map_digest,
        "output_dir": out_dir,
        "written": written,
        "unchanged": unchanged,
        "generator": generator,
    })
}

fn tool_emb_cross_compile_record(root: &Path, args: &Value) -> Value {
    let bin_arg = match required_str(args, "binary_path") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let out_arg = match required_str(args, "output_dir") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let source_commit = match required_str(args, "source_commit") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let toolchain_vendor = match required_str(args, "toolchain_vendor") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let toolchain_tool_id = match required_str(args, "toolchain_tool_id") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let toolchain_version = match required_str(args, "toolchain_version") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let target_arch = match required_str(args, "target_arch") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let target_arch = match target_arch {
        "aarch64" | "x86_64" => target_arch,
        other => return fail(format!("不支持的 target_arch: {other}")),
    };
    if let Err(e) = check_nonempty_max("source_commit", source_commit, 128) {
        return fail(e);
    }
    for (name, value) in [
        ("toolchain_vendor", toolchain_vendor),
        ("toolchain_tool_id", toolchain_tool_id),
        ("toolchain_version", toolchain_version),
    ] {
        if let Err(e) = check_nonempty_max(name, value, 256) {
            return fail(e);
        }
    }
    let compile_args_value = match args.get("compile_args").and_then(Value::as_array) {
        Some(items) => items,
        None => return fail("缺少或非法参数: compile_args"),
    };
    if compile_args_value.len() > 64 {
        return fail(format!(
            "compile_args 最多 64 项（实为 {} 项）",
            compile_args_value.len()
        ));
    }
    let mut compile_args: Vec<String> = Vec::with_capacity(compile_args_value.len());
    for (idx, item) in compile_args_value.iter().enumerate() {
        let Some(arg) = item.as_str() else {
            return fail(format!("compile_args[{idx}] 必须是字符串"));
        };
        if let Err(e) = check_nonempty_max(&format!("compile_args[{idx}]"), arg, 256) {
            return fail(e);
        }
        compile_args.push(arg.to_string());
    }
    let src = match confine_path(root, bin_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("binary_path 被拒绝: {e}")),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("output_dir 被拒绝: {e}")),
    };
    let bytes = match std::fs::read(&src) {
        Ok(b) => b,
        Err(e) => return fail(format!("无法读取嵌入式产物 {bin_arg}: {e}")),
    };
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return fail(format!("产物非合法 ELF 二进制: {bin_arg}"));
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    let elf_arch = match e_machine {
        183 => "aarch64",
        62 => "x86_64",
        other => return fail(format!("不支持的 ELF 架构号 e_machine={other}")),
    };
    if elf_arch != target_arch {
        return fail(format!(
            "wrong-target: ELF 架构 {elf_arch} 与声明目标架构 {target_arch} 不符"
        ));
    }
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return fail(format!("创建输出目录失败: {e}"));
    }
    let image_digest = sha256_digest(&bytes);
    let fname = src
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("firmware.bin");
    let record = json!({
        "source_commit": source_commit,
        "toolchain": {
            "vendor": toolchain_vendor,
            "tool_id": toolchain_tool_id,
            "version": toolchain_version,
        },
        "compile_args": compile_args,
        "target_arch": target_arch,
        "elf_arch": elf_arch,
        "image_digest": image_digest.clone(),
        "size_bytes": bytes.len(),
        "file": fname,
    });
    let record_bytes = match serde_json::to_string_pretty(&record) {
        Ok(text) => text,
        Err(e) => return fail(format!("序列化构建记录失败: {e}")),
    };
    if let Err(e) = std::fs::write(out_dir.join("build-record.json"), record_bytes) {
        return fail(format!("写入构建记录失败: {e}"));
    }
    json!({
        "ok": true,
        "arch": elf_arch,
        "elf_arch": elf_arch,
        "target_arch": target_arch,
        "image_digest": image_digest,
        "build_record": "build-record.json",
        "output_dir": out_dir,
    })
}

fn tool_emb_simulate_record(root: &Path, args: &Value) -> Value {
    let fw_arg = match required_str(args, "firmware_path") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let out_arg = match required_str(args, "output_dir") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let declared_digest = args
        .get("firmware_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let src = match confine_path(root, fw_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("firmware_path 被拒绝: {e}")),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("output_dir 被拒绝: {e}")),
    };
    let bytes = match std::fs::read(&src) {
        Ok(b) => b,
        Err(e) => return fail(format!("无法读取固件 {fw_arg}: {e}")),
    };
    let computed_digest = sha256_digest(&bytes);
    if declared_digest != computed_digest {
        return fail(format!(
            "firmware-mismatch: 固件摘要与文件不符（声明 {declared_digest}，实测 {computed_digest}）"
        ));
    }
    let emulator_vendor = match required_str(args, "emulator_vendor") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let emulator_tool_id = match required_str(args, "emulator_tool_id") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let emulator_version = match required_str(args, "emulator_version") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let scenario = match required_str(args, "scenario") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let evidence_digest = match required_str(args, "evidence_digest") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    for (name, value) in [
        ("emulator_vendor", emulator_vendor),
        ("emulator_tool_id", emulator_tool_id),
        ("emulator_version", emulator_version),
        ("scenario", scenario),
        ("evidence_digest", evidence_digest),
    ] {
        if let Err(e) = check_nonempty_max(name, value, 256) {
            return fail(e);
        }
    }
    let passed = match args.get("passed").and_then(Value::as_bool) {
        Some(b) => b,
        None => return fail("缺少或非法参数: passed"),
    };
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return fail(format!("创建输出目录失败: {e}"));
    }
    let record = json!({
        "image_digest": declared_digest,
        "emulator": {
            "vendor": emulator_vendor,
            "tool_id": emulator_tool_id,
            "version": emulator_version,
        },
        "scenario": scenario,
        "passed": passed,
        "evidence_digest": evidence_digest,
        "elf_arch": elf_arch_of(&bytes),
        "size_bytes": bytes.len(),
    });
    let record_bytes = match serde_json::to_string_pretty(&record) {
        Ok(text) => text,
        Err(e) => return fail(format!("序列化仿真记录失败: {e}")),
    };
    if let Err(e) = std::fs::write(out_dir.join("sim-record.json"), record_bytes) {
        return fail(format!("写入仿真记录失败: {e}"));
    }
    json!({
        "ok": true,
        "image_digest": declared_digest,
        "sim_record": "sim-record.json",
        "output_dir": out_dir,
    })
}

fn tool_emb_board_test_record(root: &Path, args: &Value) -> Value {
    let fw_arg = match required_str(args, "firmware_path") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let out_arg = match required_str(args, "output_dir") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let declared_digest = args
        .get("firmware_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let src = match confine_path(root, fw_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("firmware_path 被拒绝: {e}")),
    };
    let out_dir = match confine_path(root, out_arg) {
        Ok(p) => p,
        Err(e) => return fail(format!("output_dir 被拒绝: {e}")),
    };
    let bytes = match std::fs::read(&src) {
        Ok(b) => b,
        Err(e) => return fail(format!("无法读取固件 {fw_arg}: {e}")),
    };
    let computed_digest = sha256_digest(&bytes);
    if declared_digest != computed_digest {
        return fail(format!(
            "firmware-mismatch: 固件摘要与文件不符（声明 {declared_digest}，实测 {computed_digest}）"
        ));
    }
    let board_serial = match args.get("board_serial").and_then(Value::as_str) {
        Some(s) if valid_board_serial(s) => s,
        Some(s) => return fail(format!("board_serial 非法: {s:?}")),
        None => return fail("缺少或非法参数: board_serial"),
    };
    let device_receipt = match required_str(args, "device_receipt") {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    if let Err(e) = check_nonempty_max("device_receipt", device_receipt, 256) {
        return fail(e);
    }
    let unit_passed = match args.get("unit_passed").and_then(Value::as_bool) {
        Some(b) => b,
        None => return fail("缺少或非法参数: unit_passed"),
    };
    let integration_passed = match args.get("integration_passed").and_then(Value::as_bool) {
        Some(b) => b,
        None => return fail("缺少或非法参数: integration_passed"),
    };
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        return fail(format!("创建输出目录失败: {e}"));
    }
    let record = json!({
        "image_digest": declared_digest,
        "board_serial": board_serial,
        "unit_passed": unit_passed,
        "integration_passed": integration_passed,
        "device_receipt": device_receipt,
        "size_bytes": bytes.len(),
    });
    let record_bytes = match serde_json::to_string_pretty(&record) {
        Ok(text) => text,
        Err(e) => return fail(format!("序列化实板验收记录失败: {e}")),
    };
    if let Err(e) = std::fs::write(out_dir.join("board-record.json"), record_bytes) {
        return fail(format!("写入实板验收记录失败: {e}"));
    }
    json!({
        "ok": true,
        "image_digest": declared_digest,
        "board_serial": board_serial,
        "board_record": "board-record.json",
        "output_dir": out_dir,
    })
}

const MCP_STORE_MAX_BYTES: usize = 1024 * 1024;

fn mcp_store_items(root: &Path, file: &str, label: &str) -> Result<Vec<Value>, Value> {
    let path = match confine_path(root, file) {
        Ok(p) => p,
        Err(e) => return Err(json!({ "error": format!("mcp {label} store 路径被拒绝: {e}") })),
    };
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MCP_STORE_MAX_BYTES as u64 {
            return Err(json!({ "error": format!("mcp {label} store 超过 1 MiB 上限") }));
        }
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(json!({ "error": format!("mcp {label} store missing") }));
        }
        Err(e) => return Err(json!({ "error": format!("读取 mcp {label} store 失败: {e}") })),
    };
    if bytes.len() > MCP_STORE_MAX_BYTES {
        return Err(json!({ "error": format!("mcp {label} store 超过 1 MiB 上限") }));
    }
    let parsed: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return Err(json!({ "error": format!("mcp {label} store 非合法 JSON: {e}") })),
    };
    match parsed {
        Value::Array(items) => Ok(items),
        _ => Err(json!({ "error": format!("mcp {label} store 顶层必须是 JSON 数组") })),
    }
}

fn tool_mcp_requirement_list(root: &Path, _args: &Value) -> Value {
    match mcp_store_items(root, "mcp/requirements.json", "requirement") {
        Ok(items) => json!({ "count": items.len(), "items": items }),
        Err(e) => e,
    }
}

fn tool_mcp_component_inspect(root: &Path, args: &Value) -> Value {
    let id = match required_str(args, "component_id") {
        Ok(s) => s,
        Err(e) => return json!({ "error": e }),
    };
    let items = match mcp_store_items(root, "mcp/components.json", "component") {
        Ok(items) => items,
        Err(e) => return e,
    };
    match items
        .into_iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
    {
        Some(component) => json!({ "component": component }),
        None => json!({ "error": format!("component not found: {id}") }),
    }
}

fn tool_mcp_pipeline_status(root: &Path, args: &Value) -> Value {
    let id = match required_str(args, "run_id") {
        Ok(s) => s,
        Err(e) => return json!({ "error": e }),
    };
    let items = match mcp_store_items(root, "mcp/pipelines.json", "pipeline") {
        Ok(items) => items,
        Err(e) => return e,
    };
    match items
        .into_iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
    {
        Some(run) => json!({ "run": run }),
        None => json!({ "error": format!("pipeline run not found: {id}") }),
    }
}

fn tool_mcp_test_report(root: &Path, args: &Value) -> Value {
    let suite = match required_str(args, "suite") {
        Ok(s) => s,
        Err(e) => return json!({ "error": e }),
    };
    let items = match mcp_store_items(root, "mcp/tests.json", "test") {
        Ok(items) => items,
        Err(e) => return e,
    };
    match items
        .into_iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(suite))
    {
        Some(report) => json!({ "report": report }),
        None => json!({ "error": format!("test suite not found: {suite}") }),
    }
}

fn tool_mcp_task_list(root: &Path, args: &Value) -> Value {
    let owner = match required_str(args, "owner") {
        Ok(s) => s,
        Err(e) => return json!({ "error": e }),
    };
    let items = match mcp_store_items(root, "mcp/tasks.json", "task") {
        Ok(items) => items,
        Err(e) => return e,
    };
    let tasks: Vec<Value> = items
        .into_iter()
        .filter(|item| item.get("owner").and_then(Value::as_str) == Some(owner))
        .collect();
    json!({ "count": tasks.len(), "tasks": tasks })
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
                                },
                                {
                                    "name": "emb_model_codegen",
                                    "description": "Generate deterministic Rust element files and model map from a model JSON",
                                    "inputSchema": {
                                        "type": "object", "required": ["model_path", "output_dir"], "additionalProperties": false,
                                        "properties": {
                                            "model_path": { "type": "string" },
                                            "output_dir": { "type": "string" }
                                        }
                                    }
                                },
                                {
                                    "name": "emb_cross_compile_record",
                                    "description": "Record cross-compile inputs and validate ELF target architecture",
                                    "inputSchema": {
                                        "type": "object",
                                        "required": [
                                            "binary_path", "output_dir", "source_commit",
                                            "toolchain_vendor", "toolchain_tool_id", "toolchain_version",
                                            "target_arch", "compile_args"
                                        ],
                                        "additionalProperties": false,
                                        "properties": {
                                            "binary_path": { "type": "string" },
                                            "output_dir": { "type": "string" },
                                            "source_commit": { "type": "string" },
                                            "toolchain_vendor": { "type": "string" },
                                            "toolchain_tool_id": { "type": "string" },
                                            "toolchain_version": { "type": "string" },
                                            "target_arch": { "type": "string", "enum": ["aarch64", "x86_64"] },
                                            "compile_args": { "type": "array", "items": { "type": "string" } }
                                        }
                                    }
                                },
                                {
                                    "name": "emb_simulate_record",
                                    "description": "Record emulator run evidence bound to a firmware digest",
                                    "inputSchema": {
                                        "type": "object",
                                        "required": [
                                            "firmware_path", "output_dir", "firmware_digest",
                                            "emulator_vendor", "emulator_tool_id", "emulator_version",
                                            "scenario", "passed", "evidence_digest"
                                        ],
                                        "additionalProperties": false,
                                        "properties": {
                                            "firmware_path": { "type": "string" },
                                            "output_dir": { "type": "string" },
                                            "firmware_digest": { "type": "string" },
                                            "emulator_vendor": { "type": "string" },
                                            "emulator_tool_id": { "type": "string" },
                                            "emulator_version": { "type": "string" },
                                            "scenario": { "type": "string" },
                                            "passed": { "type": "boolean" },
                                            "evidence_digest": { "type": "string" }
                                        }
                                    }
                                },
                                {
                                    "name": "emb_board_test_record",
                                    "description": "Record authorized test-board unit and integration acceptance evidence",
                                    "inputSchema": {
                                        "type": "object",
                                        "required": [
                                            "firmware_path", "output_dir", "firmware_digest",
                                            "board_serial", "unit_passed", "integration_passed", "device_receipt"
                                        ],
                                        "additionalProperties": false,
                                        "properties": {
                                            "firmware_path": { "type": "string" },
                                            "output_dir": { "type": "string" },
                                            "firmware_digest": { "type": "string" },
                                            "board_serial": { "type": "string" },
                                            "unit_passed": { "type": "boolean" },
                                            "integration_passed": { "type": "boolean" },
                                            "device_receipt": { "type": "string" }
                                        }
                                    }
                                },
                                {
                                    "name": "mcp_requirement_list",
                                    "description": "List requirement records from the workspace MCP requirement store",
                                    "inputSchema": {
                                        "type": "object", "additionalProperties": false, "properties": {}
                                    }
                                },
                                {
                                    "name": "mcp_component_inspect",
                                    "description": "Inspect a component record by id from the workspace MCP component store",
                                    "inputSchema": {
                                        "type": "object", "required": ["component_id"], "additionalProperties": false,
                                        "properties": { "component_id": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "mcp_pipeline_status",
                                    "description": "Read a pipeline run status by id from the workspace MCP pipeline store",
                                    "inputSchema": {
                                        "type": "object", "required": ["run_id"], "additionalProperties": false,
                                        "properties": { "run_id": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "mcp_test_report",
                                    "description": "Read a test suite report by id from the workspace MCP test store",
                                    "inputSchema": {
                                        "type": "object", "required": ["suite"], "additionalProperties": false,
                                        "properties": { "suite": { "type": "string" } }
                                    }
                                },
                                {
                                    "name": "mcp_task_list",
                                    "description": "List task records filtered by owner from the workspace MCP task store",
                                    "inputSchema": {
                                        "type": "object", "required": ["owner"], "additionalProperties": false,
                                        "properties": { "owner": { "type": "string" } }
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
                        ("emb_model_codegen", Some(root)) => tool_emb_model_codegen(root, &arguments),
                        ("emb_cross_compile_record", Some(root)) => tool_emb_cross_compile_record(root, &arguments),
                        ("emb_simulate_record", Some(root)) => tool_emb_simulate_record(root, &arguments),
                        ("emb_board_test_record", Some(root)) => tool_emb_board_test_record(root, &arguments),
                        ("mcp_requirement_list", Some(root)) => tool_mcp_requirement_list(root, &arguments),
                        ("mcp_component_inspect", Some(root)) => tool_mcp_component_inspect(root, &arguments),
                        ("mcp_pipeline_status", Some(root)) => tool_mcp_pipeline_status(root, &arguments),
                        ("mcp_test_report", Some(root)) => tool_mcp_test_report(root, &arguments),
                        ("mcp_task_list", Some(root)) => tool_mcp_task_list(root, &arguments),
                        ("health_probe", _) => tool_health_probe(&arguments),
                        (
                            "kb_search"
                            | "arch_validate"
                            | "secret_scan"
                            | "emb_package_firmware"
                            | "emb_model_codegen"
                            | "emb_cross_compile_record"
                            | "emb_simulate_record"
                            | "emb_board_test_record"
                            | "mcp_requirement_list"
                            | "mcp_component_inspect"
                            | "mcp_pipeline_status"
                            | "mcp_test_report"
                            | "mcp_task_list",
                            None,
                        ) => {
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
