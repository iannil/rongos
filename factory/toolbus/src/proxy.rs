//! 受控 UDS Tool Proxy 引擎：
//! - 完整 MCP stdio JSON-RPC 2.0 握手（initialize → notifications/initialized → tools/call）
//! - 真实 mcp_http MCP Streamable HTTP 会话（令牌只从 root:root 0600 密钥文件读）
//! - 按 aid 强制槽位、方法、参数 schema、路径与 URL 校验，带超时执行并全量审计

use crate::{ToolPlugin, ToolProxyRequest, ToolProxyResponse, ToolRegistry, ToolRoot, ToolTransport};
use abi::Aid;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

const DEFAULT_WALL_MS: u64 = 30_000;
const REAP_GRACE_MS: u64 = 2_000;

/// 工具调用的审计记录。`allowed` 表示是否通过全部执行前校验；
/// `deny_reason` 非空表示失败原因，成功时为空串。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolAuditEntry {
    pub aid: Aid,
    pub slot: String,
    pub plugin_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: std::option::Option<std::string::String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: std::option::Option<std::string::String>,
    pub method: String,
    /// 请求里原始参数对象序列化后的 SHA-256，不记录原文
    pub args_sha256: String,
    pub allowed: bool,
    pub deny_reason: String,
    pub detail: String,
}

/// 内存审计列表的条数上限；超出丢最旧的。
pub const AUDIT_MEM_CAP: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolExecError {
    Timeout(String),
    Tool(String),
}

impl std::fmt::Display for ToolExecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToolExecError::Timeout(m) | ToolExecError::Tool(m) => f.write_str(m),
        }
    }
}

pub trait ToolExecutor: Send + Sync {
    /// `root` 是本次调用解析出的根目录（mcp_stdio 必填），其他传输忽略。
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
        root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError>;
}

/// 生产级 MCP 执行器：MCP stdio 握手与 mcp_http 的 MCP Streamable HTTP 会话
#[derive(Default)]
pub struct LocalToolExecutor;

fn write_json_line(w: &mut impl Write, val: &serde_json::Value) -> Result<(), String> {
    let mut s = serde_json::to_string(val).map_err(|e| e.to_string())?;
    s.push('\n');
    w.write_all(s.as_bytes())
        .and_then(|_| w.flush())
        .map_err(|e| format!("写入 MCP stdio 失败: {e}"))
}

fn read_json_line(r: &mut impl BufRead) -> Result<serde_json::Value, String> {
    let mut line = String::new();
    let n = r
        .read_line(&mut line)
        .map_err(|e| format!("读取 MCP stdio 失败: {e}"))?;
    if n == 0 {
        return Err("MCP stdio 对端提前关闭连接".into());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("解析 MCP JSON-RPC 响应失败: {e}"))
}

/// 限时：`policy.default_wall_ms`，0 表示 30000 毫秒。
pub fn wall_limit_ms(plugin: &ToolPlugin) -> u64 {
    if plugin.policy.default_wall_ms > 0 {
        plugin.policy.default_wall_ms
    } else {
        DEFAULT_WALL_MS
    }
}

/// 杀掉子进程所在的整个进程组并回收直接子进程。
/// 子进程启动时 `process_group(0)` 自成一组，组号等于它的 pid。
/// 只杀直接子进程不够：包装脚本 fork 出的孙进程会继续持有 stdout 管道，读线程要等它退出才返回。
fn kill_group(pid: i32, child: &mut Child) {
    let _ = child.kill();
    // SAFETY: kill(2) 只向进程组发信号；pid 是本进程刚 spawn 的子进程的进程组号，不是调用者自己的组。
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.wait();
}

fn reap_with_grace(pid: i32, child: &Mutex<Child>) {
    let deadline = Instant::now() + Duration::from_millis(REAP_GRACE_MS);
    loop {
        {
            let mut c = child.lock().unwrap();
            match c.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() >= deadline => {
                    kill_group(pid, &mut c);
                    return;
                }
                Ok(None) => {}
                Err(_) => {
                    kill_group(pid, &mut c);
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// 在限时内运行一次 MCP stdio 会话。`f` 负责 JSON-RPC 往返，握手与调用共用一个限时；
/// 超时由看门狗线程杀子进程并回收，返回后无论成败都关闭 stdin 并在宽限期内回收。
fn with_stdio_session<T>(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    root: Option<&Path>,
    limit: Duration,
    f: impl FnOnce(&mut ChildStdin, &mut BufReader<ChildStdout>) -> Result<T, String>,
) -> Result<T, ToolExecError> {
    // 探活和调用都以 factoryd 的 UID 启动。清空环境不能隔离私钥目录。
    if std::env::var_os("RONGOS_FACTORY_CONTROLLED_KB").is_some() {
        return Err(ToolExecError::Tool("受控知识库模式禁止同账户 stdio 插件".into()));
    }
    let mut cmd = Command::new(command);
    cmd.args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        // 单独成一个进程组，超时时能连同孙进程一起杀掉
        .process_group(0);
    if let Some(root) = root {
        cmd.arg("--root").arg(root);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| ToolExecError::Tool(format!("启动 MCP stdio 进程失败 ({command}): {e}")))?;
    let pid = child.id() as i32;
    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ToolExecError::Tool("无法获取 MCP stdin".into()));
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ToolExecError::Tool("无法获取 MCP stdout".into()));
    };
    let mut reader = BufReader::new(stdout);

    let child = Arc::new(Mutex::new(child));
    let timed_out = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel::<()>();
    {
        let child = child.clone();
        let timed_out = timed_out.clone();
        std::thread::spawn(move || {
            if done_rx.recv_timeout(limit).is_err() {
                timed_out.store(true, Ordering::SeqCst);
                let mut c = child.lock().unwrap();
                kill_group(pid, &mut c);
            }
        });
    }

    let outcome = f(&mut stdin, &mut reader);
    drop(stdin);
    let _ = done_tx.send(());
    reap_with_grace(pid, &child);

    let timeout_msg = format!("MCP stdio 调用超时 ({} ms)", limit.as_millis());
    if timed_out.load(Ordering::SeqCst) {
        return Err(ToolExecError::Timeout(timeout_msg));
    }
    outcome.map_err(ToolExecError::Tool)
}

/// 对 mcp_stdio 二进制执行真实 MCP initialize + tools/list 探活（不带 `--root`，不调用任何工具）。
/// 返回服务端名与 `tools/list` 的方法名集合。
pub fn probe_mcp_stdio(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    limit: Duration,
) -> Result<(String, BTreeSet<String>), String> {
    with_stdio_session(command, args, env, None, limit, |stdin, reader| {
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "rongos-healthcheck", "version": "0.1.0" }
            }
        });
        write_json_line(stdin, &init_req)?;
        let init_resp = read_json_line(reader)?;
        if let Some(err) = init_resp.get("error") {
            return Err(format!("initialize 错误: {err}"));
        }
        let list_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        write_json_line(stdin, &list_req)?;
        let list_resp = read_json_line(reader)?;
        if let Some(err) = list_resp.get("error") {
            return Err(format!("tools/list 错误: {err}"));
        }
        let tools: BTreeSet<String> = list_resp["result"]["tools"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t["name"].as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let name = init_resp["result"]["serverInfo"]["name"]
            .as_str()
            .unwrap_or("mcp-server")
            .to_string();
        Ok((name, tools))
    })
    .map_err(|e| e.to_string())
}

impl ToolExecutor for LocalToolExecutor {
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
        root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError> {
        match &plugin.transport {
            ToolTransport::McpStdio { command, args, env, .. } => {
                let root = root.ok_or_else(|| ToolExecError::Tool("mcp_stdio 调用缺少 root".into()))?;
                let limit = Duration::from_millis(wall_limit_ms(plugin));
                with_stdio_session(command, args, env, Some(root), limit, |stdin, reader| {
                    // 1. MCP 标准 initialize 握手
                    let init_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {},
                            "clientInfo": { "name": "rongos-factoryd", "version": "0.1.0" }
                        }
                    });
                    write_json_line(stdin, &init_req)?;
                    let init_resp = read_json_line(reader)?;
                    if let Some(err) = init_resp.get("error") {
                        return Err(format!("MCP initialize 失败: {err}"));
                    }

                    // 2. MCP notifications/initialized
                    let notif = serde_json::json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {}
                    });
                    write_json_line(stdin, &notif)?;

                    // 3. MCP tools/call
                    let call_req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": { "name": method, "arguments": arguments }
                    });
                    write_json_line(stdin, &call_req)?;
                    let call_resp = read_json_line(reader)?;
                    if let Some(err) = call_resp.get("error") {
                        return Err(format!("MCP tools/call 返回错误: {err}"));
                    }
                    Ok(call_resp.get("result").cloned().unwrap_or(call_resp))
                })
            }
            ToolTransport::McpHttp { url, auth_token_file } => {
                let bearer = match auth_token_file {
                    Some(p) => Some(
                        crate::mcp_http::load_bearer_token(Path::new(p)).map_err(ToolExecError::Tool)?,
                    ),
                    None => None,
                };
                crate::mcp_http::McpHttpClient::new(crate::mcp_http::UreqTransport).call_tool(
                    url,
                    bearer.as_deref(),
                    method,
                    arguments,
                    Duration::from_millis(wall_limit_ms(plugin)),
                )
            }
            ToolTransport::RongosBundle { bundle_path, .. } => Err(ToolExecError::Tool(format!(
                "rongos_bundle ({bundle_path}) 应通过 agentd 子 Agent 沙箱拉起执行"
            ))),
        }
    }
}

/// 一个 Agent 的工具授权：槽位集合与它的 workspace。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolGrant {
    pub slots: BTreeSet<String>,
    pub workspace: PathBuf,
    /// factoryd 的任务授权必须逐次提供当次规则，裸 prepare / handle 不放行。
    task: bool,
    /// 派发时绑定的"槽位 → 插件"快照。仅独立代理允许无快照时查当前注册表。
    pub bound: BTreeMap<String, ToolPlugin>,
    /// 派发时绑定的 App identity snapshot for each App-supplied plugin.
    pub bound_metadata: BTreeMap<String, crate::apps::AppPluginMetadata>,
}

/// 同时在途（已通过校验、正在执行）的 Agent 工具调用上限。
pub const MAX_INFLIGHT_TOOL_CALLS: usize = 16;

pub struct ToolProxyEngine<E: ToolExecutor> {
    pub executor: Arc<E>,
    pub grants: BTreeMap<Aid, ToolGrant>,
    audit_app_metadata: BTreeMap<String, crate::apps::AppPluginMetadata>,
    pub audit_log: Vec<ToolAuditEntry>,
    /// handle 之后尚未被调用方取走的审计条目
    pending_audit: Vec<ToolAuditEntry>,
    /// 当前在途调用数；`InflightPermit` 持有同一份计数。
    inflight: Arc<AtomicUsize>,
}

/// `prepare` 的结果：当场可答，或可以放到锁外执行的调用。
pub enum Prepared<E: ToolExecutor> {
    Immediate(ToolProxyResponse),
    Run(PreparedCall<E>),
}

/// 一次已通过全部校验的工具调用。拥有执行所需的一切，不借用引擎。
pub struct PreparedCall<E: ToolExecutor> {
    pub aid: Aid,
    pub slot: String,
    pub plugin_id: String,
    app_id: std::option::Option<std::string::String>,
    app_version: std::option::Option<std::string::String>,
    pub method: String,
    pub args_sha256: String,
    plugin: ToolPlugin,
    arguments: serde_json::Value,
    root: Option<PathBuf>,
    executor: Arc<E>,
    _permit: InflightPermit,
}

impl<E: ToolExecutor> PreparedCall<E> {
    pub fn arguments(&self) -> &serde_json::Value { &self.arguments }

    /// 执行工具。只碰执行器，不碰任何服务状态。
    pub fn run(&self) -> Result<serde_json::Value, ToolExecError> {
        self.executor.execute(&self.plugin, &self.method, &self.arguments, self.root.as_deref())
    }
}

/// 在途名额。`Drop` 时归还：无论调用是跑完、被消费还是被丢弃，名额都不会泄漏。
struct InflightPermit(Arc<AtomicUsize>);

impl Drop for InflightPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<E: ToolExecutor> ToolProxyEngine<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor: Arc::new(executor),
            grants: BTreeMap::new(),
            audit_app_metadata: BTreeMap::new(),
            audit_log: Vec::new(),
            pending_audit: Vec::new(),
            inflight: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// 记一条审计：进内存列表（封顶）并排进待取队列。
    fn record(&mut self, entry: ToolAuditEntry) {
        self.audit_log.push(entry.clone());
        if self.audit_log.len() > AUDIT_MEM_CAP {
            let excess = self.audit_log.len() - AUDIT_MEM_CAP;
            self.audit_log.drain(..excess);
        }
        self.pending_audit.push(entry);
    }

    /// 取走自上次调用以来 `handle` 新增的审计条目。
    pub fn drain_new_audit(&mut self) -> Vec<ToolAuditEntry> {
        std::mem::take(&mut self.pending_audit)
    }

    /// 启动时把磁盘日志尾部的条目装回内存列表；不进待取队列。
    pub fn restore_audit(&mut self, entries: Vec<ToolAuditEntry>) {
        let skip = entries.len().saturating_sub(AUDIT_MEM_CAP);
        self.audit_log.extend(entries.into_iter().skip(skip));
    }

    /// 授予槽位但不绑定插件快照：解析时按当前注册表（仅独立代理）。
    pub fn grant(&mut self, aid: Aid, slots: impl IntoIterator<Item = String>, workspace: impl Into<PathBuf>) {
        self.grant_bound(aid, slots, workspace, BTreeMap::new());
    }

    /// 授予槽位并把派发时刻的"槽位 → 插件"快照一并绑进授权，整体替换该 aid 的授权。
    /// 快照非空时它是这次授权的唯一事实源：热替换不会把在跑的 Agent 挪到新插件上。
    pub fn grant_bound(
        &mut self,
        aid: Aid,
        slots: impl IntoIterator<Item = String>,
        workspace: impl Into<PathBuf>,
        bound: BTreeMap<String, ToolPlugin>,
    ) {
        self.grant_bound_with_metadata(aid, slots, workspace, bound, BTreeMap::new());
    }

    pub fn grant_bound_with_metadata(
        &mut self,
        aid: Aid,
        slots: impl IntoIterator<Item = String>,
        workspace: impl Into<PathBuf>,
        bound: BTreeMap<String, ToolPlugin>,
        bound_metadata: BTreeMap<String, crate::apps::AppPluginMetadata>,
    ) {
        self.grants.insert(
            aid,
            ToolGrant {
                task: false,
                slots: slots.into_iter().collect(),
                workspace: workspace.into(),
                bound,
                bound_metadata,
            },
        );
    }

    pub fn grant_task(
        &mut self, aid: Aid, workspace: PathBuf, bound: BTreeMap<String, ToolPlugin>,
        metadata: BTreeMap<String, crate::apps::AppPluginMetadata>,
    ) {
        self.grants.insert(aid, ToolGrant {
            task: true, slots: bound.keys().cloned().collect(), workspace, bound, bound_metadata: metadata,
        });
    }

    pub fn revoke(&mut self, aid: Aid) {
        self.grants.remove(&aid);
    }

    fn rule_denial(pin: &factory_core::knowledge::Pin, rule: &factory_core::knowledge::Rule) -> (&'static str, String) {
        ("mandatory_rule", format!("强制规则 {}@{} 命中条款 {}", pin.id, pin.version, rule.clause))
    }

    pub fn reject_controlled(&mut self, call: PreparedCall<E>,
        hit: Option<&(factory_core::knowledge::Pin, factory_core::knowledge::Rule)>,
    ) -> ToolProxyResponse {
        let (reason, message) = hit.map(|(pin, rule)| Self::rule_denial(pin, rule))
            .unwrap_or_else(|| ("controlled_kb", "受控知识检索不可用".to_string()));
        self.record(ToolAuditEntry {
            aid: call.aid, slot: call.slot, plugin_id: call.plugin_id, app_id: call.app_id,
            app_version: call.app_version, method: call.method, args_sha256: call.args_sha256,
            allowed: false, deny_reason: reason.into(), detail: message.clone(),
        });
        ToolProxyResponse::Err { code: abi::EPERM, message }
    }

    #[allow(clippy::too_many_arguments)]
    fn deny(
        &mut self,
        aid: Aid,
        slot: &str,
        plugin_id: &str,
        method: &str,
        args_sha256: &str,
        reason: &str,
        code: u16,
        message: String,
    ) -> ToolProxyResponse {
        self.record(ToolAuditEntry {
            aid,
            slot: slot.to_string(),
            plugin_id: plugin_id.to_string(),
            app_id: self.audit_app_metadata.get(slot).map(|metadata| metadata.app_id.clone()),
            app_version: self.audit_app_metadata.get(slot).map(|metadata| metadata.app_version.clone()),
            method: method.to_string(),
            args_sha256: args_sha256.to_string(),
            allowed: false,
            deny_reason: reason.to_string(),
            detail: message.clone(),
        });
        ToolProxyResponse::Err { code, message }
    }

    /// 校验一次请求并决定是当场回答还是放行执行。不执行工具。
    pub fn prepare(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> Prepared<E> {
        self.prepare_with_rules(registry, req, None)
    }

    /// 每次调用由服务在完成 PID、任务归属和当前来源校验后提供；不缓存上次的放行结果。
    pub fn prepare_with_rules(
        &mut self, registry: &ToolRegistry, req: ToolProxyRequest,
        rules: Option<&[(factory_core::knowledge::Pin, factory_core::knowledge::Rule)]>,
    ) -> Prepared<E> {
        self.audit_app_metadata = registry.app_metadata_snapshot();
        match req {
            ToolProxyRequest::ListTools { aid } => {
                let Some(grant) = self.grants.get(&aid) else {
                    return Prepared::Immediate(ToolProxyResponse::Tools(vec![]));
                };
                if grant.task && rules.is_none() {
                    return Prepared::Immediate(self.deny(aid, "", "", "list", "", "rule_unavailable",
                        abi::EPERM, "任务绑定或强制规则不可用".into()));
                }
                let tools = if !grant.task && grant.bound.is_empty() {
                    grant
                        .slots
                        .iter()
                        .filter_map(|slot| registry.get_slot(slot).cloned())
                        .collect()
                } else {
                    // 派发快照非空：只报快照里的插件，快照里没有的槽位不返回
                    grant.slots.iter().filter_map(|slot| grant.bound.get(slot).cloned()).collect()
                };
                Prepared::Immediate(ToolProxyResponse::Tools(tools))
            }
            ToolProxyRequest::Invoke { aid, slot, method, arguments } => {
                let args_sha256 = crate::sha256::sha256_hex(
                    serde_json::to_string(&arguments).unwrap_or_default().as_bytes(),
                );
                if let Some(metadata) = self
                    .grants
                    .get(&aid)
                    .and_then(|grant| grant.bound_metadata.get(&slot))
                    .cloned()
                {
                    self.audit_app_metadata.insert(slot.clone(), metadata);
                }

                // 0. 并发上限：先于七步校验
                let inflight = self.inflight.load(Ordering::SeqCst);
                if inflight >= MAX_INFLIGHT_TOOL_CALLS {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        "",
                        &method,
                        &args_sha256,
                        "inflight_limit",
                        abi::EAGAIN,
                        format!("工具调用并发已达上限: 在途 {inflight} / 上限 {MAX_INFLIGHT_TOOL_CALLS}"),
                    ));
                }

                // 1. 槽位授权
                let workspace = match self.grants.get(&aid) {
                    Some(g) if g.slots.contains(&slot) => g.workspace.clone(),
                    _ => {
                        return Prepared::Immediate(self.deny(
                            aid,
                            &slot,
                            "",
                            &method,
                            &args_sha256,
                            "ungranted",
                            abi::EPERM,
                            format!("越权调用: aid={aid} 未获授权槽位 {slot}"),
                        ));
                    }
                };

                // 2. 槽位有已注册插件：授权带派发快照时只认快照里的插件，不回退注册表
                // 外层 None = 没有快照（按当前注册表解析）；外层 Some = 快照是唯一事实源，
                // 快照里没有这个槽位就是 no_plugin。
                let bound_plugin = match self.grants.get(&aid) {
                    Some(g) if g.task || !g.bound.is_empty() => Some(g.bound.get(&slot).cloned()),
                    _ => None,
                };
                let plugin = match &bound_plugin {
                    Some(snapshot) => snapshot.as_ref(),
                    None => registry.get_slot(&slot),
                };
                let Some(plugin) = plugin else {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        "",
                        &method,
                        &args_sha256,
                        "no_plugin",
                        abi::ESRCH,
                        format!("槽位 {slot} 当前无已注册插件"),
                    ));
                };
                let plugin_id = plugin.id.clone();

                if self.grants[&aid].task {
                    let Some(rules) = rules else {
                        return Prepared::Immediate(self.deny(aid, &slot, &plugin_id, &method, &args_sha256,
                            "rule_unavailable", abi::EPERM, "任务绑定或强制规则不可用".into()));
                    };
                    if let Some((pin, rule)) = rules.iter().find(|(_, rule)| rule.denies(&slot, &method)) {
                        let (reason, message) = Self::rule_denial(pin, rule);
                        return Prepared::Immediate(self.deny(aid, &slot, &plugin_id, &method, &args_sha256,
                            reason, abi::EPERM, message));
                    }
                }

                // 3. 审批门禁
                if plugin.policy.requires_approval {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "requires_approval",
                        abi::EPERM,
                        format!("工具 {plugin_id} 需经人工审批门禁放行"),
                    ));
                }

                // 4. 方法已声明
                let Some(m) = plugin.methods.iter().find(|m| m.name == method) else {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "undeclared_method",
                        abi::EPERM,
                        format!("插件 {plugin_id} 未声明方法 {method}"),
                    ));
                };

                // 4b. 契约门卫：未通过重审的契约阻断；方法必须获当前规范版本批准
                if let Some(contract) = registry.contract_for_slot(&slot) {
                    if !contract.state.usable() {
                        return Prepared::Immediate(self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "changed-schema",
                            abi::EPERM,
                            format!(
                                "契约 {} 状态为 {}，未通过重审，拒绝调用",
                                contract.service,
                                contract.state.as_label()
                            ),
                        ));
                    }
                    if !contract.admit(&method) {
                        return Prepared::Immediate(self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "method_binding",
                            abi::EPERM,
                            format!(
                                "方法 {method} 未获契约 {} (规范 {}) 批准",
                                contract.service, contract.spec_digest
                            ),
                        ));
                    }
                }

                // 5. 参数通过 schema
                if let Err(e) = crate::schema::validate_args(&m.args_schema, &arguments) {
                    return Prepared::Immediate(self.deny(
                        aid,
                        &slot,
                        &plugin_id,
                        &method,
                        &args_sha256,
                        "schema",
                        abi::EINVAL,
                        format!("参数不合 schema: {e}"),
                    ));
                }

                // 解析本次调用的 root（mcp_stdio 必有）
                let root: Option<PathBuf> = match &plugin.transport {
                    ToolTransport::McpStdio { root: ToolRoot::Workspace, .. } => Some(workspace),
                    ToolTransport::McpStdio { root: ToolRoot::Fixed(p), .. } => Some(PathBuf::from(p)),
                    _ => None,
                };
                let root = match root {
                    Some(r) => match r.canonicalize() {
                        Ok(c) => Some(c),
                        Err(_) => {
                            return Prepared::Immediate(self.deny(
                                aid,
                                &slot,
                                &plugin_id,
                                &method,
                                &args_sha256,
                                "root_unavailable",
                                abi::EPERM,
                                format!("根目录不可用: {}", r.display()),
                            ));
                        }
                    },
                    None => None,
                };

                // 6. path_args 约束到 root 内，通过后替换为规范路径
                let mut sanitized = arguments.clone();
                if let Some(root) = &root {
                    for name in &m.path_args {
                        let Some(v) = arguments.get(name).and_then(|v| v.as_str()) else {
                            return Prepared::Immediate(self.deny(
                                aid,
                                &slot,
                                &plugin_id,
                                &method,
                                &args_sha256,
                                "schema",
                                abi::EINVAL,
                                format!("路径参数 {name} 必须是字符串"),
                            ));
                        };
                        match crate::pathconf::confine_path(root, v) {
                            Ok(p) => {
                                sanitized[name.as_str()] =
                                    serde_json::Value::String(p.to_string_lossy().into_owned());
                            }
                            Err(_) => {
                                return Prepared::Immediate(self.deny(
                                    aid,
                                    &slot,
                                    &plugin_id,
                                    &method,
                                    &args_sha256,
                                    "path_escape",
                                    abi::EPERM,
                                    format!("路径参数 {name} 越界"),
                                ));
                            }
                        }
                    }
                }

                // 7. url_args 按前缀匹配白名单
                for name in &m.url_args {
                    let Some(v) = arguments.get(name).and_then(|v| v.as_str()) else {
                        return Prepared::Immediate(self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "schema",
                            abi::EINVAL,
                            format!("URL 参数 {name} 必须是字符串"),
                        ));
                    };
                    if !m.url_allowlist.iter().any(|p| v.starts_with(p.as_str())) {
                        return Prepared::Immediate(self.deny(
                            aid,
                            &slot,
                            &plugin_id,
                            &method,
                            &args_sha256,
                            "url_not_allowed",
                            abi::EPERM,
                            format!("URL 参数 {name} 不在白名单"),
                        ));
                    }
                }

                // 8. 放行：占一个在途名额，参数用替换后的副本
                self.inflight.fetch_add(1, Ordering::SeqCst);
                Prepared::Run(PreparedCall {
                    aid,
                    app_id: self.audit_app_metadata.get(&slot).map(|metadata| metadata.app_id.clone()),
                    app_version: self.audit_app_metadata.get(&slot).map(|metadata| metadata.app_version.clone()),
                    slot,
                    plugin_id,
                    method,
                    args_sha256,
                    plugin: plugin.clone(),
                    arguments: sanitized,
                    root,
                    executor: self.executor.clone(),
                    _permit: InflightPermit(self.inflight.clone()),
                })
            }
        }
    }

    /// 记账一次已执行的调用并给出响应。`call` 在函数结束时被丢弃，名额归还。
    pub fn finish(
        &mut self,
        call: PreparedCall<E>,
        outcome: Result<serde_json::Value, ToolExecError>,
    ) -> ToolProxyResponse {
        let PreparedCall {
            aid,
            slot,
            plugin_id,
            app_id,
            app_version,
            method,
            args_sha256,
            ..
        } = call;
        let (deny_reason, detail, result) = match outcome {
            Ok(output) => ("", "ok".to_string(), ToolProxyResponse::Result { ok: true, output }),
            Err(ToolExecError::Timeout(msg)) => {
                ("timeout", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
            }
            Err(ToolExecError::Tool(msg)) => {
                ("tool_error", msg.clone(), ToolProxyResponse::Err { code: abi::EINVAL, message: msg })
            }
        };
        self.record(ToolAuditEntry {
            aid,
            slot,
            plugin_id,
            app_id,
            app_version,
            method,
            args_sha256,
            allowed: true,
            deny_reason: deny_reason.to_string(),
            detail,
        });
        result
    }

    /// 锁内包装：准备 → 执行 → 记账。
    pub fn handle(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> ToolProxyResponse {
        match self.prepare(registry, req) {
            Prepared::Immediate(resp) => resp,
            Prepared::Run(call) => {
                let outcome = call.run();
                self.finish(call, outcome)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MethodKind, ToolMethod, ToolPolicy, ToolRoot};
    use factory_core::roles::Stage;
    use serde_json::json;
    use std::sync::Mutex;

    struct MockExec;
    impl ToolExecutor for MockExec {
        fn execute(
            &self,
            plugin: &ToolPlugin,
            method: &str,
            arguments: &serde_json::Value,
            root: Option<&Path>,
        ) -> Result<serde_json::Value, ToolExecError> {
            Ok(json!({
                "plugin": plugin.id,
                "method": method,
                "args": arguments,
                "root": root.map(|p| p.to_string_lossy().into_owned()),
            }))
        }
    }

    struct RecordingExec {
        calls: Mutex<Vec<(String, serde_json::Value, Option<PathBuf>)>>,
    }
    impl ToolExecutor for RecordingExec {
        fn execute(
            &self,
            _plugin: &ToolPlugin,
            method: &str,
            arguments: &serde_json::Value,
            root: Option<&Path>,
        ) -> Result<serde_json::Value, ToolExecError> {
            self.calls.lock().unwrap().push((
                method.to_string(),
                arguments.clone(),
                root.map(Path::to_path_buf),
            ));
            Ok(json!({ "ok": true }))
        }
    }

    fn schema(props: serde_json::Value, required: &[&str]) -> serde_json::Value {
        json!({ "type": "object", "required": required, "additionalProperties": false, "properties": props })
    }

    fn method(
        name: &str,
        kind: MethodKind,
        path_args: &[&str],
        url_args: &[&str],
        url_allowlist: &[&str],
        args_schema: serde_json::Value,
    ) -> ToolMethod {
        ToolMethod {
            name: name.into(),
            kind,
            path_args: path_args.iter().map(|s| s.to_string()).collect(),
            url_args: url_args.iter().map(|s| s.to_string()).collect(),
            url_allowlist: url_allowlist.iter().map(|s| s.to_string()).collect(),
            args_schema,
        }
    }

    fn stdio_plugin(id: &str, slot: &str, root: ToolRoot, methods: Vec<ToolMethod>) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root,
            },
            policy: ToolPolicy::default(),
            methods,
        }
    }

    fn invoke<E: ToolExecutor>(
        proxy: &mut ToolProxyEngine<E>,
        reg: &ToolRegistry,
        aid: Aid,
        slot: &str,
        method: &str,
        arguments: serde_json::Value,
    ) -> ToolProxyResponse {
        proxy.handle(
            reg,
            ToolProxyRequest::Invoke { aid, slot: slot.into(), method: method.into(), arguments },
        )
    }

    fn is_err(resp: &ToolProxyResponse, code: u16) -> bool {
        matches!(resp, ToolProxyResponse::Err { code: c, .. } if *c == code)
    }

    fn reasons<E: ToolExecutor>(proxy: &ToolProxyEngine<E>) -> Vec<&str> {
        proxy.audit_log.iter().map(|e| e.deny_reason.as_str()).collect()
    }

    /// 进程内测试用的插件：mcp_http + 不可达 URL，宿主上不执行任何命令。
    fn http_plugin(id: &str, slot: &str, methods: Vec<ToolMethod>) -> ToolPlugin {
        ToolPlugin {
            id: id.into(),
            name: id.into(),
            stage: Stage::DevBuild,
            slot: slot.into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpHttp {
                url: "http://127.0.0.1:1/".into(),
                auth_token_file: None,
            },
            policy: ToolPolicy::default(),
            methods,
        }
    }

    fn invoke_req(aid: Aid) -> ToolProxyRequest {
        ToolProxyRequest::Invoke {
            aid,
            slot: "kb.docs".into(),
            method: "kb_search".into(),
            arguments: json!({}),
        }
    }

    fn prepared_call<E: ToolExecutor>(p: Prepared<E>) -> PreparedCall<E> {
        match p {
            Prepared::Run(call) => call,
            Prepared::Immediate(other) => panic!("应放行执行，得到 {other:?}"),
        }
    }

    #[test]
    fn the_seventeenth_in_flight_call_is_denied_and_slots_come_back() {
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin(
            "kb",
            "kb.docs",
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        let mut calls: Vec<PreparedCall<MockExec>> = (0..MAX_INFLIGHT_TOOL_CALLS)
            .map(|_| prepared_call(proxy.prepare(&reg, invoke_req(1))))
            .collect();

        match proxy.prepare(&reg, invoke_req(1)) {
            Prepared::Immediate(ToolProxyResponse::Err { code, message }) => {
                assert_eq!(code, abi::EAGAIN);
                assert_eq!(message, "工具调用并发已达上限: 在途 16 / 上限 16");
            }
            _ => panic!("第 17 个在途调用必须被拒"),
        }
        let last = proxy.audit_log.last().unwrap();
        assert!(!last.allowed);
        assert_eq!(last.deny_reason, "inflight_limit");
        assert_eq!(last.plugin_id, "", "上限拒绝发生在插件解析之前");

        // ListTools 不占名额
        assert!(matches!(
            proxy.prepare(&reg, ToolProxyRequest::ListTools { aid: 1 }),
            Prepared::Immediate(ToolProxyResponse::Tools(_))
        ));

        // 丢弃一个在途调用（不 finish）：名额归还
        drop(calls.pop());
        calls.push(prepared_call(proxy.prepare(&reg, invoke_req(1))));

        // finish 一个：名额归还，审计记 allowed: true
        let done = calls.remove(0);
        let outcome = done.run();
        assert!(matches!(proxy.finish(done, outcome), ToolProxyResponse::Result { ok: true, .. }));
        assert!(proxy.audit_log.last().unwrap().allowed);
        calls.push(prepared_call(proxy.prepare(&reg, invoke_req(1))));

        drop(calls);
    }

    #[test]
    fn finish_maps_timeout_and_tool_errors_to_the_same_audit_and_response() {
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin(
            "kb",
            "kb.docs",
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        for (err, reason, text) in [
            (ToolExecError::Timeout("超时".into()), "timeout", "超时"),
            (ToolExecError::Tool("失败".into()), "tool_error", "失败"),
        ] {
            let call = prepared_call(proxy.prepare(&reg, invoke_req(1)));
            match proxy.finish(call, Err(err)) {
                ToolProxyResponse::Err { code, message } => {
                    assert_eq!(code, abi::EINVAL);
                    assert_eq!(message, text);
                }
                other => panic!("工具错误必须映射为 Err: {other:?}"),
            }
            let last = proxy.audit_log.last().unwrap();
            assert!(last.allowed);
            assert_eq!(last.deny_reason, reason);
            assert_eq!(last.detail, text);
        }
        assert_eq!(proxy.drain_new_audit().len(), 2, "两条都进待取队列");
    }

    #[test]
    fn proxy_enforces_grants_approval_gate_and_audits() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "scm-git",
            "scm.git",
            ToolRoot::Workspace,
            vec![method("status", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut gated = stdio_plugin(
            "ops-deploy",
            "ops.deploy",
            ToolRoot::Workspace,
            vec![method("rollout", MethodKind::Write, &[], &[], &[], schema(json!({}), &[]))],
        );
        gated.policy.requires_approval = true;
        reg.register(gated).unwrap();

        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(10, ["scm.git".to_string(), "ops.deploy".to_string(), "nope.x".to_string()], std::env::temp_dir());

        let ok = invoke(&mut proxy, &reg, 10, "scm.git", "status", json!({}));
        assert!(matches!(ok, ToolProxyResponse::Result { ok: true, .. }));
        let denied = invoke(&mut proxy, &reg, 99, "scm.git", "status", json!({}));
        assert!(is_err(&denied, abi::EPERM));
        let gated = invoke(&mut proxy, &reg, 10, "ops.deploy", "rollout", json!({}));
        assert!(is_err(&gated, abi::EPERM));
        let no_plugin = invoke(&mut proxy, &reg, 10, "nope.x", "status", json!({}));
        assert!(is_err(&no_plugin, abi::ESRCH));
        assert_eq!(reasons(&proxy), ["", "ungranted", "requires_approval", "no_plugin"]);
        assert!(proxy.audit_log.iter().all(|e| e.args_sha256.len() == 64));
    }

    #[test]
    fn undeclared_method_and_schema_violations_are_denied() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method(
                "kb_search",
                MethodKind::Read,
                &[],
                &[],
                &[],
                schema(json!({ "query": { "type": "string" } }), &["query"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "run_tests", json!({ "command": "id" })), abi::EPERM));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})), abi::EINVAL));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": "x", "cmd": "id" })), abi::EINVAL));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": 1 })), abi::EINVAL));
        assert!(matches!(invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({ "query": "x" })), ToolProxyResponse::Result { ok: true, .. }));
        assert_eq!(reasons(&proxy), ["undeclared_method", "schema", "schema", "schema", ""]);
    }

    #[test]
    fn path_args_are_confined_and_replaced_with_canonical_path() {
        let base = std::env::temp_dir().join(format!("rongos-proxy-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/doc.md"), "ok").unwrap();
        std::fs::write(base.join("outside.md"), "secret").unwrap();
        std::os::unix::fs::symlink(base.join("outside.md"), root.join("link")).unwrap();
        let root = root.canonicalize().unwrap();

        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "arch",
            "arch.model",
            ToolRoot::Workspace,
            vec![method(
                "arch_validate",
                MethodKind::Read,
                &["path"],
                &[],
                &[],
                schema(json!({ "path": { "type": "string" } }), &["path"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(RecordingExec { calls: Mutex::new(vec![]) });
        proxy.grant(1, ["arch.model".to_string()], root.clone());

        assert!(matches!(invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": "sub/doc.md" })), ToolProxyResponse::Result { ok: true, .. }));
        {
            let calls = proxy.executor.calls.lock().unwrap();
            assert_eq!(calls[0].1["path"], json!(root.join("sub/doc.md").to_string_lossy()));
            assert_eq!(calls[0].2, Some(root.clone()));
        }
        for bad in ["/etc/hosts", "../outside.md", base.join("outside.md").to_str().unwrap(), "link"] {
            assert!(is_err(&invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": bad })), abi::EPERM), "{bad}");
        }
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "arch.model", "arch_validate", json!({ "path": 5 })), abi::EINVAL));
        assert_eq!(reasons(&proxy), ["", "path_escape", "path_escape", "path_escape", "path_escape", "schema"]);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn url_args_must_match_allowlist_prefix() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "obs",
            "obs.telemetry",
            ToolRoot::Workspace,
            vec![method(
                "health_probe",
                MethodKind::Read,
                &[],
                &["url"],
                &["http://127.0.0.1:9108/"],
                schema(json!({ "url": { "type": "string" } }), &["url"]),
            )],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["obs.telemetry".to_string()], std::env::temp_dir());

        assert!(matches!(invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://127.0.0.1:9108/healthz" })), ToolProxyResponse::Result { ok: true, .. }));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://169.254.169.254/latest/meta-data/" })), abi::EPERM));
        assert!(is_err(&invoke(&mut proxy, &reg, 1, "obs.telemetry", "health_probe", json!({ "url": "http://127.0.0.1:9109/healthz" })), abi::EPERM));
        assert_eq!(reasons(&proxy), ["", "url_not_allowed", "url_not_allowed"]);
    }

    #[test]
    fn root_resolves_per_grant_and_missing_root_is_denied() {
        let base = std::env::temp_dir().join(format!("rongos-proxy-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws_a = base.join("a");
        let ws_b = base.join("b");
        let kb = base.join("kb");
        for d in [&ws_a, &ws_b, &kb] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (ws_a, ws_b, kb) = (ws_a.canonicalize().unwrap(), ws_b.canonicalize().unwrap(), kb.canonicalize().unwrap());

        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "sec",
            "sec.scan",
            ToolRoot::Workspace,
            vec![method("secret_scan", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Fixed(kb.to_string_lossy().into_owned()),
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(RecordingExec { calls: Mutex::new(vec![]) });
        proxy.grant(1, ["sec.scan".to_string(), "kb.docs".to_string()], ws_a.clone());
        proxy.grant(2, ["sec.scan".to_string()], ws_b.clone());
        proxy.grant(3, ["sec.scan".to_string()], base.join("missing"));

        invoke(&mut proxy, &reg, 1, "sec.scan", "secret_scan", json!({}));
        invoke(&mut proxy, &reg, 2, "sec.scan", "secret_scan", json!({}));
        invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({}));
        assert!(is_err(&invoke(&mut proxy, &reg, 3, "sec.scan", "secret_scan", json!({})), abi::EPERM));
        {
            let calls = proxy.executor.calls.lock().unwrap();
            assert_eq!(calls[0].2, Some(ws_a.clone()));
            assert_eq!(calls[1].2, Some(ws_b.clone()));
            assert_eq!(calls[2].2, Some(kb.clone()));
        }
        assert_eq!(reasons(&proxy).last(), Some(&"root_unavailable"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn list_tools_does_not_write_audit() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());
        let resp = proxy.handle(&reg, ToolProxyRequest::ListTools { aid: 1 });
        match resp {
            ToolProxyResponse::Tools(tools) => {
                assert_eq!(tools.len(), 1);
                assert_eq!(tools[0].methods[0].name, "kb_search");
            }
            other => panic!("预期 Tools: {other:?}"),
        }
        assert!(proxy.audit_log.is_empty());
    }

    #[test]
    fn stdio_call_times_out_and_kills_child() {
        let mut plugin = stdio_plugin(
            "slow",
            "x.slow",
            ToolRoot::Fixed("/tmp".into()),
            vec![method("noop", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        );
        // 执行器会追加 `--root /tmp`，`sleep` 遇到多余参数会立刻退出，所以套一层 sh
        plugin.transport = ToolTransport::McpStdio {
            command: "/bin/sh".into(),
            args: vec!["-c".into(), "/bin/sleep 30".into()],
            env: BTreeMap::new(),
            root: ToolRoot::Fixed("/tmp".into()),
        };
        plugin.policy.default_wall_ms = 300;
        let start = Instant::now();
        let err = LocalToolExecutor
            .execute(&plugin, "noop", &json!({}), Some(Path::new("/tmp")))
            .unwrap_err();
        assert!(matches!(err, ToolExecError::Timeout(_)), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(5), "超时必须及时返回");
    }

    #[test]
    fn new_audit_entries_are_queued_and_the_memory_list_is_capped() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);

        // 未授权：每次被拒的调用各产生一条审计
        for _ in 0..3 {
            assert!(is_err(&invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})), abi::EPERM));
        }
        let drained = proxy.drain_new_audit();
        assert_eq!(drained.len(), 3, "三次拒绝应各排进一条待取审计");
        assert!(drained.iter().all(|e| e.deny_reason == "ungranted"));
        assert_eq!(proxy.audit_log.len(), 3, "内存列表保留已取走的条目");
        assert!(proxy.drain_new_audit().is_empty(), "取走后队列清空");

        // 放行的调用同样进待取队列：允许路径的审计不能漏。
        proxy.grant(2, ["kb.docs".to_string()], std::env::temp_dir());
        assert!(matches!(
            invoke(&mut proxy, &reg, 2, "kb.docs", "kb_search", json!({})),
            ToolProxyResponse::Result { ok: true, .. }
        ));
        let allowed = proxy.drain_new_audit();
        assert_eq!(allowed.len(), 1, "放行的调用也要排进待取审计");
        assert!(allowed[0].allowed && allowed[0].deny_reason.is_empty());
        assert_eq!(proxy.audit_log.len(), 4, "内存列表再添一条");

        proxy.restore_audit(drained);
        assert_eq!(proxy.audit_log.len(), 7, "启动恢复的条目追加到内存列表");
        assert!(proxy.drain_new_audit().is_empty(), "恢复的条目不进待取队列");

        // 封顶：再产生 AUDIT_MEM_CAP + 10 条，aid 逐条不同，用来分辨丢的是哪一端。
        // 此前内存列表已有 7 条，所以循环的第 11 条（aid 110）是封顶后的第一条。
        for i in 0..(AUDIT_MEM_CAP + 10) {
            let _ = invoke(&mut proxy, &reg, 100 + i as u32, "kb.docs", "kb_search", json!({}));
        }
        let _ = proxy.drain_new_audit();
        assert_eq!(proxy.audit_log.len(), AUDIT_MEM_CAP, "内存列表封顶");
        assert_eq!(proxy.audit_log[0].aid, 110, "封顶丢最旧的");
        assert_eq!(proxy.audit_log[0].deny_reason, "ungranted");
        assert_eq!(
            proxy.audit_log[AUDIT_MEM_CAP - 1].aid,
            100 + (AUDIT_MEM_CAP + 9) as u32,
            "最新的必须保留"
        );

        // 启动恢复：一次给超过上限的批次，只保留最后 AUDIT_MEM_CAP 条。
        let mut fresh = ToolProxyEngine::new(MockExec);
        let many: Vec<ToolAuditEntry> = (0..(AUDIT_MEM_CAP as u32 + 5))
            .map(|i| ToolAuditEntry {
                aid: i,
                slot: "kb.docs".into(),
                plugin_id: "kb".into(),
                app_id: None,
                app_version: None,
                method: "kb_search".into(),
                args_sha256: String::new(),
                allowed: false,
                deny_reason: "ungranted".into(),
                detail: String::new(),
            })
            .collect();
        fresh.restore_audit(many);
        assert_eq!(fresh.audit_log.len(), AUDIT_MEM_CAP, "恢复批次超过上限时截到上限");
        assert_eq!(fresh.audit_log[0].aid, 5, "恢复时丢最旧的");
        assert!(fresh.drain_new_audit().is_empty(), "恢复的条目不进待取队列");
    }

    /// 派发时绑定的插件：热替换注册表不得把在跑的 Agent 挪到新插件上。
    #[test]
    fn running_agent_keeps_the_plugin_bound_at_dispatch_after_registry_swap() {
        let kb = vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))];
        let v1 = http_plugin("kb-v1", "kb.docs", kb.clone());
        let v2 = http_plugin("kb-v2", "kb.docs", kb);

        let mut reg = ToolRegistry::default();
        reg.register(v1.clone()).unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        let mut bound = BTreeMap::new();
        bound.insert("kb.docs".to_string(), v1.clone());
        proxy.grant_bound(1, ["kb.docs".to_string()], std::env::temp_dir(), bound);

        // 热替换：注册表里 kb.docs 换成 kb-v2
        reg.register(v2.clone()).unwrap();

        match invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})) {
            ToolProxyResponse::Result { ok: true, output } => assert_eq!(output["plugin"], json!("kb-v1")),
            other => panic!("在跑的 Agent 应放行并执行: {other:?}"),
        }
        assert_eq!(proxy.audit_log.last().unwrap().plugin_id, "kb-v1");

        match proxy.handle(&reg, ToolProxyRequest::ListTools { aid: 1 }) {
            ToolProxyResponse::Tools(tools) => {
                assert_eq!(tools.len(), 1);
                assert_eq!(tools[0].id, "kb-v1");
            }
            other => panic!("预期 Tools: {other:?}"),
        }

        // 新派发：快照里绑的是 kb-v2
        let mut bound = BTreeMap::new();
        bound.insert("kb.docs".to_string(), v2);
        proxy.grant_bound(2, ["kb.docs".to_string()], std::env::temp_dir(), bound);
        match invoke(&mut proxy, &reg, 2, "kb.docs", "kb_search", json!({})) {
            ToolProxyResponse::Result { ok: true, output } => assert_eq!(output["plugin"], json!("kb-v2")),
            other => panic!("新派发应放行并执行: {other:?}"),
        }
        assert_eq!(proxy.audit_log.last().unwrap().plugin_id, "kb-v2");
    }

    /// 重启后从 WAL 恢复的授权没有快照：照旧按当前注册表解析。
    #[test]
    fn grant_restored_without_snapshot_follows_the_current_registry() {
        let kb = vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))];
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin("kb-v1", "kb.docs", kb.clone())).unwrap();
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        match invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})) {
            ToolProxyResponse::Result { ok: true, output } => assert_eq!(output["plugin"], json!("kb-v1")),
            other => panic!("恢复的授权应放行并执行: {other:?}"),
        }

        reg.register(http_plugin("kb-v2", "kb.docs", kb)).unwrap();
        match invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})) {
            ToolProxyResponse::Result { ok: true, output } => assert_eq!(output["plugin"], json!("kb-v2")),
            other => panic!("恢复的授权应放行并执行: {other:?}"),
        }
        assert_eq!(proxy.audit_log.last().unwrap().plugin_id, "kb-v2");
    }

    /// 快照是唯一事实源：快照里没有的槽位即使注册表里有插件也不回退。
    #[test]
    fn snapshot_grant_does_not_fall_back_to_registry_for_unbound_slot() {
        let mut reg = ToolRegistry::default();
        reg.register(http_plugin(
            "kb-v1",
            "kb.docs",
            vec![method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();
        reg.register(http_plugin(
            "sec",
            "sec.scan",
            vec![method("secret_scan", MethodKind::Read, &[], &[], &[], schema(json!({}), &[]))],
        ))
        .unwrap();

        let mut proxy = ToolProxyEngine::new(MockExec);
        let mut bound = BTreeMap::new();
        bound.insert("kb.docs".to_string(), reg.get_slot("kb.docs").unwrap().clone());
        proxy.grant_bound(
            1,
            ["kb.docs".to_string(), "sec.scan".to_string()],
            std::env::temp_dir(),
            bound,
        );

        let resp = invoke(&mut proxy, &reg, 1, "sec.scan", "secret_scan", json!({}));
        assert!(is_err(&resp, abi::ESRCH), "{resp:?}");
        let last = proxy.audit_log.last().unwrap();
        assert_eq!(last.deny_reason, "no_plugin");
    }

    fn openapi_contract(
        operation_ids: &[&str],
        state: crate::openapi::ApprovalState,
    ) -> crate::openapi::OpenApiContract {
        use crate::openapi::ApprovedMethod;
        crate::openapi::OpenApiContract {
            service: "widgets".into(),
            spec_digest: "sha256:spec1".into(),
            revision: 1,
            state,
            methods: operation_ids
                .iter()
                .map(|id| ApprovedMethod {
                    operation_id: (*id).to_string(),
                    http_method: "get".into(),
                    path: "/widgets".into(),
                    schema_digest: "sha256:schema1".into(),
                    timeout_ms: 1000,
                    idempotent: true,
                    args_schema: schema(json!({}), &[]),
                    url_args: vec![],
                    url_allowlist: vec![],
                    requires_approval: false,
                })
                .collect(),
        }
    }

    #[test]
    fn openapi_contract_gate_enforces_method_binding_and_changed_schema() {
        let mut reg = ToolRegistry::default();
        reg.register(stdio_plugin(
            "kb",
            "kb.docs",
            ToolRoot::Workspace,
            vec![
                method("kb_search", MethodKind::Read, &[], &[], &[], schema(json!({}), &[])),
                method("extra", MethodKind::Read, &[], &[], &[], schema(json!({}), &[])),
            ],
        ))
        .unwrap();
        reg.openapi.insert(
            "kb.docs".into(),
            openapi_contract(&["kb_search"], crate::openapi::ApprovalState::Approved),
        );
        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(1, ["kb.docs".to_string()], std::env::temp_dir());

        assert!(matches!(
            invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({})),
            ToolProxyResponse::Result { ok: true, .. }
        ));
        assert!(proxy.drain_new_audit().iter().all(|entry| entry.allowed));

        // 插件已声明但未获契约批准的方法 → method_binding
        let denied = invoke(&mut proxy, &reg, 1, "kb.docs", "extra", json!({}));
        assert!(is_err(&denied, abi::EPERM), "{denied:?}");
        let audit = proxy.drain_new_audit();
        assert_eq!(audit.len(), 1);
        assert!(!audit[0].allowed);
        assert_eq!(audit[0].deny_reason, "method_binding");

        // 契约未通过重审 → changed-schema 阻断，EPERM
        reg.openapi.get_mut("kb.docs").unwrap().state = crate::openapi::ApprovalState::ChangedSchema;
        let denied = invoke(&mut proxy, &reg, 1, "kb.docs", "kb_search", json!({}));
        assert!(is_err(&denied, abi::EPERM), "{denied:?}");
        let audit = proxy.drain_new_audit();
        assert_eq!(audit.len(), 1);
        assert!(!audit[0].allowed);
        assert_eq!(audit[0].deny_reason, "changed-schema");
        assert!(proxy.audit_log.iter().all(|entry| entry.args_sha256.len() == 64));
    }
}
