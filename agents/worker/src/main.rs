//! agents/worker (M12) — rongos 首个内置“OS as Agent”任务执行器:
//! - 复用 M10/M11 原语(llm_chat_stream_with_id / tool_calls / llm_cancel / checkpoint_suspend)
//! - 与模型协议解耦:gateway 自动适配 Anthropic / OpenAI(DeepSeek/Qwen/OpenRouter/Ollama)
//! - 严格工作区隔离:list_dir / read_file / write_file 禁止路径逃逸与越界 symlink
//! - opt-in 命令执行:run_cmd 仅在显式 --allow-exec 时启用,受 OS 沙箱与 15s 超时约束
//! - 跨重启断点续跑:收到 SIGUSR1 时立即中止在途推理并 checkpoint_suspend 保存对话上下文

use abi::LlmMessage;
use librongos::LlmError;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_READ_BYTES: usize = 64 * 1024;
const MAX_CMD_OUTPUT_BYTES: usize = 16 * 1024;
const CMD_TIMEOUT_SECS: u64 = 15;

// agentd 的日志按 AID 追加。普通工单的末行只携带本次 worker 输出的尾部。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Handoff {
    nonce: String,
    tail: String,
}

impl Handoff {
    fn append(&mut self, text: &str) {
        self.tail.push_str(text);
        if let Some((offset, ch)) = self.tail.char_indices().rev().nth(4000) {
            self.tail.drain(..offset + ch.len_utf8());
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct WorkerState {
    task: String,
    workspace: String,
    max_steps: usize,
    max_tokens_per_turn: u32,
    model: Option<String>,
    allow_exec: bool,
    #[serde(default)]
    private_output: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    handoff: Option<Handoff>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    tool_proxy_sock: Option<String>,
    step: usize,
    total_in: u64,
    total_out: u64,
    messages: Vec<LlmMessage>,
}

impl WorkerState {
    fn remember(&mut self, text: &str) {
        if let Some(handoff) = &mut self.handoff {
            handoff.append(text);
        }
    }

    fn finish_output(&mut self, message: String, error: bool) {
        if error {
            eprintln!("{message}");
        } else {
            println!("{message}");
        }
        if self.private_output {
            return;
        }
        let (Some(mut handoff), Some(aid)) = (self.handoff.take(), librongos::self_aid()) else {
            return;
        };
        handoff.append(&message);
        handoff.append("\n");
        let lines: Vec<_> = handoff.tail.lines().collect();
        let tail = lines[lines.len().saturating_sub(40)..].join("\n") + "\n";
        println!("[rongos-handoff-v1] {}", serde_json::json!([aid, handoff.nonce, tail]));
    }
}

fn default_workspace() -> String {
    if let Ok(p) = std::env::var("RONGOS_WORKSPACE") {
        if !p.is_empty() {
            return p;
        }
    }
    if Path::new("/var/lib/rongos/workspaces").is_dir() {
        "/var/lib/rongos/workspaces".into()
    } else {
        "/tmp/rongos-work".into()
    }
}

fn parse_args(args: &[String]) -> Result<WorkerState, String> {
    let mut workspace = default_workspace();
    let mut max_steps: usize = 12;
    let mut max_tokens_per_turn: u32 = 1024;
    let mut model: Option<String> = None;
    let mut allow_exec = std::env::var("RONGOS_WORKER_ALLOW_EXEC").ok().as_deref() == Some("1");
    let mut role: Option<String> = None;
    let mut tool_proxy_sock: Option<String> = std::env::var("RONGOS_TOOL_PROXY_SOCK")
        .ok()
        .filter(|s| !s.is_empty());
    let mut private_output = false;
    let mut handoff = None;
    let mut task_parts: Vec<String> = Vec::new();
    let mut i = 0;
    let mut in_task = false;

    while i < args.len() {
        let a = &args[i];
        if in_task {
            task_parts.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "--" => {
                in_task = true;
                i += 1;
            }
            "--workspace" => {
                i += 1;
                workspace = args.get(i).ok_or("--workspace 缺少目录参数")?.clone();
                i += 1;
            }
            "--max-steps" => {
                i += 1;
                let v = args.get(i).ok_or("--max-steps 缺少数值")?;
                max_steps = v.parse::<usize>().map_err(|_| format!("--max-steps 非法: {v}"))?.max(1);
                i += 1;
            }
            "--max-tokens" => {
                i += 1;
                let v = args.get(i).ok_or("--max-tokens 缺少数值")?;
                max_tokens_per_turn = v.parse::<u32>().map_err(|_| format!("--max-tokens 非法: {v}"))?.max(16);
                i += 1;
            }
            "--model" => {
                i += 1;
                model = Some(args.get(i).ok_or("--model 缺少模型名")?.clone());
                i += 1;
            }
            "--handoff" => {
                i += 1;
                let nonce = args.get(i).ok_or("--handoff 缺少派发标识")?;
                if nonce.len() != 64 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("--handoff 派发标识无效".into());
                }
                handoff = Some(Handoff { nonce: nonce.clone(), tail: String::new() });
                i += 1;
            }
            "--private-output" => {
                private_output = true;
                i += 1;
            }
            "--allow-exec" => {
                allow_exec = true;
                i += 1;
            }
            "--role" => {
                i += 1;
                role = Some(args.get(i).ok_or("--role 缺少角色名")?.clone());
                i += 1;
            }
            "--tool-proxy" => {
                i += 1;
                tool_proxy_sock = Some(args.get(i).ok_or("--tool-proxy 缺少 UDS 路径")?.clone());
                i += 1;
            }
            other if other.starts_with("--") => {
                return Err(format!("未知参数: {other}"));
            }
            _ => {
                in_task = true;
                task_parts.push(a.clone());
                i += 1;
            }
        }
    }

    let task = task_parts.join(" ").trim().to_string();
    if task.is_empty() {
        return Err("用法: worker [--workspace <dir>] [--max-steps N] [--max-tokens N] [--model M] [--allow-exec] [--] <任务描述>".into());
    }
    let messages = vec![LlmMessage {
        role: "user".into(),
        content: serde_json::json!(task),
    }];
    Ok(WorkerState {
        task,
        workspace,
        max_steps,
        max_tokens_per_turn,
        model,
        allow_exec,
        private_output,
        handoff: if private_output { None } else { handoff },
        role,
        tool_proxy_sock,
        step: 0,
        total_in: 0,
        total_out: 0,
        messages,
    })
}

/// 严格校验相对路径不得逃逸受控工作区(禁绝对路径、禁 `..`、禁越界 symlink)
fn resolve_existing_in_workspace(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_p = Path::new(rel);
    if rel_p.is_absolute() || rel_p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("路径越界拒绝(禁止绝对路径或 ..): {rel}"));
    }
    let canon_root = root.canonicalize().map_err(|e| format!("工作区不可访问: {e}"))?;
    let target = if rel.is_empty() || rel == "." {
        canon_root.clone()
    } else {
        canon_root.join(rel_p)
    };
    let canon = target.canonicalize().map_err(|e| format!("目标不存在或不可解析({rel}): {e}"))?;
    if !canon.starts_with(&canon_root) {
        return Err(format!("路径经 symlink 逃逸工作区: {rel}"));
    }
    Ok(canon)
}

fn resolve_writable_in_workspace(root: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_p = Path::new(rel);
    if rel.is_empty() || rel_p.is_absolute() || rel_p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("写入路径非法(禁止绝对路径或 ..): {rel}"));
    }
    let canon_root = root.canonicalize().map_err(|e| format!("工作区不可访问: {e}"))?;
    let target = canon_root.join(rel_p);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建父目录失败: {e}"))?;
        let canon_parent = parent.canonicalize().map_err(|e| format!("父目录解析失败: {e}"))?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(format!("写入父目录逃逸工作区: {rel}"));
        }
        if target.exists() {
            let canon_existing = target.canonicalize().map_err(|e| format!("目标解析失败: {e}"))?;
            if !canon_existing.starts_with(&canon_root) {
                return Err(format!("写入目标 symlink 逃逸工作区: {rel}"));
            }
        }
        let file_name = target.file_name().ok_or_else(|| format!("无效文件名: {rel}"))?;
        return Ok(canon_parent.join(file_name));
    }
    Err(format!("无效写入路径: {rel}"))
}

fn tool_definitions(allow_exec: bool, proxy_tools: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut tools = vec![
        serde_json::json!({
            "name": "list_dir",
            "description": "List files and subdirectories inside the controlled workspace.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative path inside workspace (empty or '.' for root)." }
                }
            }
        }),
        serde_json::json!({
            "name": "read_file",
            "description": "Read a UTF-8 text file inside the controlled workspace (capped at 64 KiB).",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path inside workspace." }
                },
                "required": ["path"]
            }
        }),
        serde_json::json!({
            "name": "write_file",
            "description": "Atomically write UTF-8 text content to a file inside the controlled workspace.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path inside workspace." },
                    "content": { "type": "string", "description": "Full text content to write." }
                },
                "required": ["path", "content"]
            }
        }),
        serde_json::json!({
            "name": "os_agents",
            "description": "Inspect currently active OS agents via librongos::list().",
            "input_schema": {
                "type": "object",
                "properties": {}
            }
        }),
    ];
    if allow_exec {
        tools.push(serde_json::json!({
            "name": "run_cmd",
            "description": "Execute a shell command inside the controlled workspace (timeout 15s, output capped 16 KiB).",
            "input_schema": {
                "type": "object",
                "properties": {
                    "command": { "type": "string", "description": "Shell command to execute via /bin/sh -c." }
                },
                "required": ["command"]
            }
        }));
    }
    if !proxy_tools.is_empty() {
        let mut desc = String::from(
            "Invoke an authorized MCP tool via factoryd UDS Tool Proxy (network-isolated). \
             Only the listed slot/method pairs are accepted:\n",
        );
        for p in proxy_tools {
            let slot = p["slot"].as_str().unwrap_or("?");
            for m in p["methods"].as_array().into_iter().flatten() {
                desc.push_str(&format!(
                    "- {slot}/{} ({}) args_schema={}\n",
                    m["name"].as_str().unwrap_or("?"),
                    m["kind"].as_str().unwrap_or("read"),
                    m["args_schema"]
                ));
            }
        }
        tools.push(serde_json::json!({
            "name": "mcp_call",
            "description": desc,
            "input_schema": {
                "type": "object",
                "properties": {
                    "slot": { "type": "string", "description": "Authorized tool slot name." },
                    "method": { "type": "string", "description": "MCP tool method name." },
                    "arguments": { "type": "object", "description": "JSON arguments object." }
                },
                "required": ["slot", "method"]
            }
        }));
    }
    tools
}

fn discover_proxy_tools(sock: &str) -> Vec<serde_json::Value> {
    let Some(aid) = librongos::self_aid() else {
        return Vec::new();
    };
    let Ok(mut s) = std::os::unix::net::UnixStream::connect(sock) else {
        return Vec::new();
    };
    let req = serde_json::json!({ "ToolProxy": { "ListTools": { "aid": aid } } });
    if abi::write_msg(&mut s, &req).is_err() {
        return Vec::new();
    }
    let Ok(resp) = abi::read_msg::<serde_json::Value>(&mut s) else {
        return Vec::new();
    };
    resp["ToolProxy"]["Tools"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn invoke_tool_proxy(sock: &str, slot: &str, method: &str, arguments: &serde_json::Value) -> String {
    let Some(aid) = librongos::self_aid() else {
        return "error: 缺少 RONGOS_AID，无法通过 ToolProxy 鉴权".into();
    };
    let mut s = match std::os::unix::net::UnixStream::connect(sock) {
        Ok(s) => s,
        Err(e) => return format!("error: 连接 ToolProxy ({sock}) 失败: {e}"),
    };
    let req = serde_json::json!({
        "ToolProxy": {
            "Invoke": {
                "aid": aid,
                "slot": slot,
                "method": method,
                "arguments": arguments,
            }
        }
    });
    if let Err(e) = abi::write_msg(&mut s, &req) {
        return format!("error: 发送 ToolProxy 请求失败: {e}");
    }
    match abi::read_msg::<serde_json::Value>(&mut s) {
        Ok(resp) => {
            if let Some(err) = resp.get("Err") {
                return format!("error: factoryd 拒绝: {err}");
            }
            if let Some(tp_err) = resp["ToolProxy"].get("Err") {
                return format!("error: tool_proxy 拒绝: {tp_err}");
            }
            serde_json::to_string(&resp["ToolProxy"]["Result"]["output"])
                .unwrap_or_else(|_| resp.to_string())
        }
        Err(e) => format!("error: 读取 ToolProxy 响应失败: {e}"),
    }
}

fn system_prompt_for_role(workspace: &str, role: Option<&str>) -> String {
    let role_guidance = match role {
        Some("ai-req") => "Role: AI Requirements Analyst (项目管理态). Produce clear functional requirements, acceptance criteria, and reuse suggestions.",
        Some("ai-design") => "Role: AI Architect (架构设计态). Produce 4A architecture blueprints, interface contracts, and review checklists.",
        Some("ai-code") => "Role: AI Software Engineer (开发构建态). Implement clean, tested code strictly inside the workspace and verify builds.",
        Some("ai-test") => "Role: AI QA Engineer (质量验证态). Write automated tests, verify edge cases, and report objective test evidence.",
        Some("ai-ops") => "Role: AI Operations Engineer (运行维护态). Prepare safe rollout plans and verify rollback/health conditions.",
        Some("ai-observe") => "Role: AI Observability Analyst (一体化观测). Analyze metrics and logs to identify root causes objectively.",
        _ => "Role: General OS Task Worker.",
    };
    format!(
        "You are rongos worker operating strictly inside workspace '{workspace}'. {role_guidance} \
         Use the provided tools to inspect, modify, or verify files accurately and concisely. \
         Never fabricate file contents or command outputs."
    )
}

fn execute_tool(
    root: &Path,
    allow_exec: bool,
    tool_proxy_sock: Option<&str>,
    name: &str,
    input: &serde_json::Value,
) -> String {
    match name {
        "list_dir" => {
            let rel = input["path"].as_str().unwrap_or(".");
            let dir = match resolve_existing_in_workspace(root, rel) {
                Ok(p) => p,
                Err(e) => return format!("error: {e}"),
            };
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(e) => return format!("error: 读取目录失败: {e}"),
            };
            let mut items = Vec::new();
            for entry in rd.flatten().take(200) {
                let kind = entry.file_type().map(|t| if t.is_dir() { "dir" } else { "file" }).unwrap_or("other");
                items.push(format!("{kind}\t{}", entry.file_name().to_string_lossy()));
            }
            items.sort();
            if items.is_empty() { "(empty)".into() } else { items.join("\n") }
        }
        "read_file" => {
            let Some(rel) = input["path"].as_str() else {
                return "error: 缺少 path 参数".into();
            };
            let path = match resolve_existing_in_workspace(root, rel) {
                Ok(p) => p,
                Err(e) => return format!("error: {e}"),
            };
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(e) => return format!("error: 读取文件失败: {e}"),
            };
            if bytes.len() > MAX_READ_BYTES {
                let mut s = String::from_utf8_lossy(&bytes[..MAX_READ_BYTES]).into_owned();
                s.push_str(&format!("\n... [truncated, total {} bytes]", bytes.len()));
                s
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        }
        "write_file" => {
            let Some(rel) = input["path"].as_str() else {
                return "error: 缺少 path 参数".into();
            };
            let Some(content) = input["content"].as_str() else {
                return "error: 缺少 content 参数".into();
            };
            let path = match resolve_writable_in_workspace(root, rel) {
                Ok(p) => p,
                Err(e) => return format!("error: {e}"),
            };
            let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
            if let Err(e) = std::fs::write(&tmp, content.as_bytes()) {
                return format!("error: 写临时文件失败: {e}");
            }
            if let Err(e) = std::fs::rename(&tmp, &path) {
                let _ = std::fs::remove_file(&tmp);
                return format!("error: 原子落盘失败: {e}");
            }
            format!("ok: wrote {} bytes to {rel}", content.len())
        }
        "os_agents" => match librongos::list() {
            Ok(list) => {
                if list.is_empty() {
                    "(no agents)".into()
                } else {
                    list.iter()
                        .map(|a| format!("aid={} name={} state={} tokens={}", a.aid, a.name, a.state, a.quota.tokens))
                        .collect::<Vec<_>>()
                        .join("\n")
                }
            }
            Err(e) => format!("error: librongos::list 失败: {e:?}"),
        },
        "run_cmd" => {
            if !allow_exec {
                return "error: run_cmd 未授权(需启用 --allow-exec)".into();
            }
            let Some(cmd) = input["command"].as_str() else {
                return "error: 缺少 command 参数".into();
            };
            run_bounded_cmd(root, cmd)
        }
        "mcp_call" => {
            let Some(sock) = tool_proxy_sock else {
                return "error: 未配置 ToolProxy UDS 地址".into();
            };
            let Some(slot) = input["slot"].as_str() else {
                return "error: 缺少 slot 参数".into();
            };
            let Some(method) = input["method"].as_str() else {
                return "error: 缺少 method 参数".into();
            };
            let args = input
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| serde_json::json!({}));
            invoke_tool_proxy(sock, slot, method, &args)
        }
        other => format!("error: 未知工具: {other}"),
    }
}

fn run_bounded_cmd(root: &Path, cmd: &str) -> String {
    let mut child = match Command::new("/bin/sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("error: 启动命令失败: {e}"),
    };
    let deadline = Instant::now() + Duration::from_secs(CMD_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };
    let mut out = Vec::new();
    if let Some(mut so) = child.stdout.take() {
        let _ = std::io::Read::read_to_end(&mut so, &mut out);
    }
    if let Some(mut se) = child.stderr.take() {
        let _ = std::io::Read::read_to_end(&mut se, &mut out);
    }
    let truncated = out.len() > MAX_CMD_OUTPUT_BYTES;
    let body = String::from_utf8_lossy(&out[..out.len().min(MAX_CMD_OUTPUT_BYTES)]).into_owned();
    match status {
        Some(st) => format!(
            "exit={}\n{}{}",
            st.code().unwrap_or(-1),
            body,
            if truncated { "\n... [output truncated]" } else { "" }
        ),
        None => format!("error: command timed out after {CMD_TIMEOUT_SECS}s\n{body}"),
    }
}

fn try_deep_suspend(state: &WorkerState) {
    if !librongos::suspend_requested() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec(state) {
        if librongos::checkpoint_suspend(&bytes).is_err() {
            librongos::clear_suspend_requested();
        }
    } else {
        librongos::clear_suspend_requested();
    }
}

mod inspect;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--inspect-snapshot-v1") {
        let mut args = std::env::args().skip(2);
        if let (Some(input), None) = (args.next(), args.next()) {
            if let Some(summary) = inspect::summarize(&input) {
                println!("{summary}");
                return;
            }
        }
        std::process::exit(2);
    }
    librongos::install_suspend_handler();
    let mut state = if let Some(ckpt_path) = librongos::checkpoint_path() {
        match std::fs::read(&ckpt_path).and_then(|b| {
            serde_json::from_slice::<WorkerState>(&b).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) {
            Ok(s) => {
                println!("[worker] resumed from checkpoint step={} workspace={}", s.step, s.workspace);
                s
            }
            Err(e) => {
                eprintln!("[worker] checkpoint 恢复失败: {e}");
                std::process::exit(1);
            }
        }
    } else {
        let args: Vec<String> = std::env::args().skip(1).collect();
        match parse_args(&args) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[worker] {e}");
                std::process::exit(2);
            }
        }
    };

    let root = PathBuf::from(&state.workspace);
    if let Err(e) = std::fs::create_dir_all(&root) {
        eprintln!("[worker] 创建工作区 {} 失败: {e}", root.display());
        std::process::exit(1);
    }

    let system = system_prompt_for_role(&state.workspace, state.role.as_deref());
    let proxy_tools = state
        .tool_proxy_sock
        .as_deref()
        .map(discover_proxy_tools)
        .unwrap_or_default();
    let tools = tool_definitions(state.allow_exec, &proxy_tools);

    while state.step < state.max_steps {
        try_deep_suspend(&state);
        state.step += 1;
        let req_id = librongos::next_request_id();
        let mut streamed_any = false;
        let res = librongos::llm_chat_stream_with_id(
            req_id,
            &system,
            state.messages.clone(),
            tools.clone(),
            state.model.clone(),
            state.max_tokens_per_turn,
            |ch| {
                if !state.private_output && !ch.text_delta.is_empty() {
                    print!("{}", ch.text_delta);
                    let _ = std::io::stdout().flush();
                    state.remember(&ch.text_delta);
                    streamed_any = true;
                }
                !librongos::suspend_requested()
            },
        );
        if streamed_any {
            println!();
            state.remember("\n");
        }
        match res {
            Ok(out) => {
                state.total_in += out.input_tokens;
                state.total_out += out.output_tokens;
                if out.tool_calls.is_empty() {
                    if !state.private_output && !streamed_any && !out.text.is_empty() {
                        println!("{}", out.text);
                        state.remember(&out.text);
                        state.remember("\n");
                    }
                    state.finish_output(format!(
                        "[worker] done steps={} tokens_in={} tokens_out={}",
                        state.step, state.total_in, state.total_out
                    ), false);
                    return;
                }
                // 追加 assistant 回合(文本 + tool_use 块)
                let mut assistant_blocks = Vec::new();
                if !out.text.is_empty() {
                    assistant_blocks.push(serde_json::json!({ "type": "text", "text": out.text }));
                }
                for tc in &out.tool_calls {
                    assistant_blocks.push(tc.clone());
                }
                state.messages.push(LlmMessage {
                    role: "assistant".into(),
                    content: serde_json::Value::Array(assistant_blocks),
                });

                // 逐个执行工具并组装 tool_result 块
                let mut result_blocks = Vec::new();
                for tc in &out.tool_calls {
                    let id = tc["id"].as_str().unwrap_or("");
                    let name = tc["name"].as_str().unwrap_or("");
                    let input = &tc["input"];
                    let output = execute_tool(
                        &root,
                        state.allow_exec,
                        state.tool_proxy_sock.as_deref(),
                        name,
                        input,
                    );
                    if !state.private_output {
                        let preview: String = output.chars().take(120).collect();
                        let line = format!("[worker step={} tool={}] {}", state.step, name, preview.replace('\n', " "));
                        println!("{line}");
                        state.remember(&line);
                        state.remember("\n");
                    }
                    result_blocks.push(serde_json::json!({
                        "type": "tool_result",
                        "tool_use_id": id,
                        "content": output,
                    }));
                }
                state.messages.push(LlmMessage {
                    role: "user".into(),
                    content: serde_json::Value::Array(result_blocks),
                });
                try_deep_suspend(&state);
            }
            Err(LlmError::Quota) => {
                state.finish_output(format!(
                    "[worker] quota exceeded at step={} tokens_in={} tokens_out={}",
                    state.step, state.total_in, state.total_out
                ), true);
                std::process::exit(abi::EXIT_QUOTA);
            }
            Err(LlmError::Cancelled) => {
                if librongos::suspend_requested() {
                    // 挂起前步数回退 1,恢复后重跑被中断的这一步
                    state.step = state.step.saturating_sub(1);
                    try_deep_suspend(&state);
                }
                state.finish_output(format!("[worker] cancelled at step={}", state.step), true);
                std::process::exit(130);
            }
            Err(e) => {
                if state.private_output {
                    eprintln!("[worker] llm error at step={}", state.step);
                } else {
                    state.finish_output(format!("[worker] llm error at step={}: {e:?}", state.step), true);
                }
                std::process::exit(1);
            }
        }
    }

    state.finish_output(format!(
        "[worker] reached max_steps={} tokens_in={} tokens_out={}",
        state.max_steps, state.total_in, state.total_out
    ), true);
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_extracts_flags_and_task() {
        let args: Vec<String> = [
            "--workspace", "/tmp/w1",
            "--max-steps", "5",
            "--max-tokens", "512",
            "--model", "deepseek-chat",
            "--allow-exec",
            "--", "summarize", "readme",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let s = parse_args(&args).unwrap();
        assert_eq!(s.workspace, "/tmp/w1");
        assert_eq!(s.max_steps, 5);
        assert_eq!(s.max_tokens_per_turn, 512);
        assert_eq!(s.model.as_deref(), Some("deepseek-chat"));
        assert!(s.allow_exec);
        assert_eq!(s.task, "summarize readme");
    }

    #[test]
    fn workspace_containment_blocks_escape_and_symlinks() {
        let base = std::env::temp_dir().join(format!("rongos-worker-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(base.join("secret.txt"), "top-secret").unwrap();
        std::fs::write(ws.join("ok.txt"), "hello-ws").unwrap();
        std::os::unix::fs::symlink(base.join("secret.txt"), ws.join("escape_link")).unwrap();

        // 合法读/写/列目录
        assert_eq!(execute_tool(&ws, false, None, "read_file", &serde_json::json!({"path": "ok.txt"})), "hello-ws");
        let wr = execute_tool(&ws, false, None, "write_file", &serde_json::json!({"path": "sub/out.txt", "content": "done"}));
        assert!(wr.starts_with("ok:"), "{wr}");
        assert_eq!(std::fs::read_to_string(ws.join("sub/out.txt")).unwrap(), "done");

        // 逃逸攻击:绝对路径、..、越界 symlink 必须拒绝
        assert!(execute_tool(&ws, false, None, "read_file", &serde_json::json!({"path": "../secret.txt"})).starts_with("error:"));
        assert!(execute_tool(&ws, false, None, "read_file", &serde_json::json!({"path": "/etc/passwd"})).starts_with("error:"));
        assert!(execute_tool(&ws, false, None, "read_file", &serde_json::json!({"path": "escape_link"})).starts_with("error:"));
        assert!(execute_tool(&ws, false, None, "write_file", &serde_json::json!({"path": "../pwn.txt", "content": "x"})).starts_with("error:"));
        assert!(execute_tool(&ws, false, None, "write_file", &serde_json::json!({"path": "escape_link", "content": "x"})).starts_with("error:"));

        // 未授权 run_cmd 必须拒绝
        assert!(execute_tool(&ws, false, None, "run_cmd", &serde_json::json!({"command": "echo hi"})).starts_with("error:"));
        // 授权 run_cmd 正常执行
        assert!(execute_tool(&ws, true, None, "run_cmd", &serde_json::json!({"command": "echo hi"})).contains("hi"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn worker_state_checkpoint_roundtrip() {
        let s = WorkerState {
            task: "analyze logs".into(),
            workspace: "/tmp/ws".into(),
            max_steps: 8,
            max_tokens_per_turn: 512,
            model: Some("qwen-plus".into()),
            allow_exec: false,
            private_output: false,
            handoff: None,
            role: Some("ai-code".into()),
            tool_proxy_sock: Some("/run/rongos/factoryd.sock".into()),
            step: 3,
            total_in: 120,
            total_out: 45,
            messages: vec![LlmMessage { role: "user".into(), content: serde_json::json!("analyze logs") }],
        };
        let bytes = serde_json::to_vec(&s).unwrap();
        let back: WorkerState = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn mcp_call_description_lists_methods_and_schema() {
        let plugins = vec![serde_json::json!({
            "slot": "scm.git",
            "methods": [{
                "name": "repo_search",
                "kind": "read",
                "args_schema": { "type": "object", "required": ["pattern"] }
            }]
        })];
        let tools = tool_definitions(false, &plugins);
        let mcp = tools.iter().find(|t| t["name"] == "mcp_call").expect("应包含 mcp_call");
        let desc = mcp["description"].as_str().unwrap();
        assert!(desc.contains("scm.git/repo_search"), "{desc}");
        assert!(desc.contains("pattern"), "{desc}");
        assert!(tool_definitions(false, &[]).iter().all(|t| t["name"] != "mcp_call"));
    }
}
