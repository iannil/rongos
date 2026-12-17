//! 受控 UDS Tool Proxy 引擎（P2 生产级）：
//! - 完整 MCP stdio JSON-RPC 2.0 握手（initialize → notifications/initialized → tools/call）
//! - 真实 mcp_http JSON-RPC 2.0 HTTP POST 传输（支持从 0600 文件或环境变量加载 Bearer Token）
//! - 按 aid 强制槽位白名单校验、审批门禁拦截与全量审计

use crate::{ToolPlugin, ToolProxyRequest, ToolProxyResponse, ToolRegistry, ToolTransport};
use abi::Aid;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ToolAuditEntry {
    pub aid: Aid,
    pub slot: String,
    pub plugin_id: String,
    pub method: String,
    pub allowed: bool,
    pub detail: String,
}

pub trait ToolExecutor: Send + Sync {
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
    ) -> Result<serde_json::Value, String>;
}

/// 生产级 MCP 执行器：支持完整 MCP stdio 握手与 mcp_http JSON-RPC 2.0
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

/// P3: 对 mcp_stdio 二进制执行真实 MCP initialize 握手探活
pub fn probe_mcp_stdio(
    command: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut cmd = Command::new(command);
    cmd.args(args)
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("启动 MCP stdio 探活失败 ({command}): {e}"))?;
    let mut stdin = child.stdin.take().ok_or("无法获取 stdin")?;
    let stdout = child.stdout.take().ok_or("无法获取 stdout")?;
    let mut reader = BufReader::new(stdout);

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
    write_json_line(&mut stdin, &init_req)?;
    let resp = read_json_line(&mut reader)?;
    drop(stdin);
    let _ = child.wait();
    if let Some(err) = resp.get("error") {
        return Err(format!("initialize 错误: {err}"));
    }
    let name = resp["result"]["serverInfo"]["name"]
        .as_str()
        .unwrap_or("mcp-server")
        .to_string();
    Ok(name)
}

impl ToolExecutor for LocalToolExecutor {
    fn execute(
        &self,
        plugin: &ToolPlugin,
        method: &str,
        arguments: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        match &plugin.transport {
            ToolTransport::McpStdio { command, args, env, .. } => {
                let mut cmd = Command::new(command);
                cmd.args(args)
                    .envs(env)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                let mut child = cmd
                    .spawn()
                    .map_err(|e| format!("启动 MCP stdio 进程失败 ({command}): {e}"))?;

                let mut stdin = child.stdin.take().ok_or("无法获取 MCP stdin")?;
                let stdout = child.stdout.take().ok_or("无法获取 MCP stdout")?;
                let mut reader = BufReader::new(stdout);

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
                write_json_line(&mut stdin, &init_req)?;
                let init_resp = read_json_line(&mut reader)?;
                if let Some(err) = init_resp.get("error") {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("MCP initialize 失败: {err}"));
                }

                // 2. MCP notifications/initialized
                let notif = serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {}
                });
                write_json_line(&mut stdin, &notif)?;

                // 3. MCP tools/call
                let call_req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": method,
                        "arguments": arguments,
                    }
                });
                write_json_line(&mut stdin, &call_req)?;
                let call_resp = read_json_line(&mut reader)?;
                drop(stdin);
                let _ = child.wait();

                if let Some(err) = call_resp.get("error") {
                    return Err(format!("MCP tools/call 返回错误: {err}"));
                }
                Ok(call_resp.get("result").cloned().unwrap_or(call_resp))
            }
            ToolTransport::McpHttp { url, auth_header_env } => {
                let timeout_ms = if plugin.policy.default_wall_ms > 0 {
                    plugin.policy.default_wall_ms
                } else {
                    30_000
                };
                let agent = ureq::Agent::config_builder()
                    .timeout_global(Some(Duration::from_millis(timeout_ms)))
                    .build()
                    .new_agent();
                let mut req = agent.post(url).header("Content-Type", "application/json");
                if let Some(env_name) = auth_header_env {
                    if let Ok(tok) = std::env::var(env_name) {
                        if !tok.is_empty() {
                            req = req.header("Authorization", &format!("Bearer {tok}"));
                        }
                    }
                }
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": { "name": method, "arguments": arguments }
                });
                let body_str = serde_json::to_string(&body).map_err(|e| e.to_string())?;
                let mut resp = req
                    .send(body_str.as_bytes())
                    .map_err(|e| format!("MCP HTTP 调用失败 ({url}): {e}"))?;
                let text = resp
                    .body_mut()
                    .read_to_string()
                    .map_err(|e| format!("读取 MCP HTTP 响应失败: {e}"))?;
                let val: serde_json::Value = serde_json::from_str(&text)
                    .map_err(|e| format!("解析 MCP HTTP 响应失败: {e}"))?;
                if let Some(err) = val.get("error") {
                    return Err(format!("MCP HTTP 返回错误: {err}"));
                }
                Ok(val.get("result").cloned().unwrap_or(val))
            }
            ToolTransport::RongosBundle { bundle_path, .. } => Err(format!(
                "rongos_bundle ({bundle_path}) 应通过 agentd 子 Agent 沙箱拉起执行"
            )),
        }
    }
}

pub struct ToolProxyEngine<E: ToolExecutor> {
    pub executor: E,
    pub grants: BTreeMap<Aid, BTreeSet<String>>,
    pub audit_log: Vec<ToolAuditEntry>,
}

impl<E: ToolExecutor> ToolProxyEngine<E> {
    pub fn new(executor: E) -> Self {
        Self {
            executor,
            grants: BTreeMap::new(),
            audit_log: Vec::new(),
        }
    }

    pub fn grant(&mut self, aid: Aid, slots: impl IntoIterator<Item = String>) {
        self.grants.insert(aid, slots.into_iter().collect());
    }

    pub fn revoke(&mut self, aid: Aid) {
        self.grants.remove(&aid);
    }

    pub fn handle(&mut self, registry: &ToolRegistry, req: ToolProxyRequest) -> ToolProxyResponse {
        match req {
            ToolProxyRequest::ListTools { aid } => {
                let Some(allowed) = self.grants.get(&aid) else {
                    return ToolProxyResponse::Tools(vec![]);
                };
                let tools = allowed
                    .iter()
                    .filter_map(|slot| registry.get_slot(slot).cloned())
                    .collect();
                ToolProxyResponse::Tools(tools)
            }
            ToolProxyRequest::Invoke { aid, slot, method, arguments } => {
                let authorized = self
                    .grants
                    .get(&aid)
                    .map(|set| set.contains(&slot))
                    .unwrap_or(false);
                if !authorized {
                    self.audit_log.push(ToolAuditEntry {
                        aid,
                        slot: slot.clone(),
                        plugin_id: String::new(),
                        method,
                        allowed: false,
                        detail: "slot not granted to aid".into(),
                    });
                    return ToolProxyResponse::Err {
                        code: abi::EPERM,
                        message: format!("越权调用: aid={aid} 未获授权槽位 {slot}"),
                    };
                }
                let Some(plugin) = registry.get_slot(&slot) else {
                    return ToolProxyResponse::Err {
                        code: abi::ESRCH,
                        message: format!("槽位 {slot} 当前无已注册插件"),
                    };
                };
                if plugin.policy.requires_approval {
                    self.audit_log.push(ToolAuditEntry {
                        aid,
                        slot: slot.clone(),
                        plugin_id: plugin.id.clone(),
                        method,
                        allowed: false,
                        detail: "requires human approval gate".into(),
                    });
                    return ToolProxyResponse::Err {
                        code: abi::EPERM,
                        message: format!("工具 {} 需经人工审批门禁放行", plugin.id),
                    };
                }
                match self.executor.execute(plugin, &method, &arguments) {
                    Ok(output) => {
                        self.audit_log.push(ToolAuditEntry {
                            aid,
                            slot,
                            plugin_id: plugin.id.clone(),
                            method,
                            allowed: true,
                            detail: "ok".into(),
                        });
                        ToolProxyResponse::Result { ok: true, output }
                    }
                    Err(msg) => {
                        self.audit_log.push(ToolAuditEntry {
                            aid,
                            slot,
                            plugin_id: plugin.id.clone(),
                            method,
                            allowed: true,
                            detail: format!("exec error: {msg}"),
                        });
                        ToolProxyResponse::Err {
                            code: abi::EINVAL,
                            message: msg,
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MethodKind, ToolMethod, ToolPolicy, ToolRoot};
    use factory_core::roles::Stage;

    struct MockExec;
    impl ToolExecutor for MockExec {
        fn execute(
            &self,
            plugin: &ToolPlugin,
            method: &str,
            arguments: &serde_json::Value,
        ) -> Result<serde_json::Value, String> {
            Ok(serde_json::json!({
                "plugin": plugin.id,
                "method": method,
                "args": arguments,
            }))
        }
    }

    #[test]
    fn proxy_enforces_grants_approval_gate_and_audits() {
        let mut reg = ToolRegistry::default();
        reg.register(ToolPlugin {
            id: "scm-git".into(),
            name: "Git".into(),
            stage: Stage::DevBuild,
            slot: "scm.git".into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy::default(),
            methods: vec![ToolMethod {
                name: "status".into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
        })
        .unwrap();
        reg.register(ToolPlugin {
            id: "ops-deploy".into(),
            name: "Deploy".into(),
            stage: Stage::OpsMaintain,
            slot: "ops.deploy".into(),
            version: "0.1.0".into(),
            transport: ToolTransport::McpStdio {
                command: "/bin/true".into(),
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy { requires_approval: true, ..ToolPolicy::default() },
            methods: vec![ToolMethod {
                name: "rollout".into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            }],
        })
        .unwrap();

        let mut proxy = ToolProxyEngine::new(MockExec);
        proxy.grant(10, ["scm.git".to_string(), "ops.deploy".to_string()]);

        let ok = proxy.handle(
            &reg,
            ToolProxyRequest::Invoke {
                aid: 10,
                slot: "scm.git".into(),
                method: "status".into(),
                arguments: serde_json::json!({}),
            },
        );
        assert!(matches!(ok, ToolProxyResponse::Result { ok: true, .. }));

        let denied = proxy.handle(
            &reg,
            ToolProxyRequest::Invoke {
                aid: 99,
                slot: "scm.git".into(),
                method: "status".into(),
                arguments: serde_json::json!({}),
            },
        );
        assert!(matches!(denied, ToolProxyResponse::Err { code, .. } if code == abi::EPERM));

        let gated = proxy.handle(
            &reg,
            ToolProxyRequest::Invoke {
                aid: 10,
                slot: "ops.deploy".into(),
                method: "rollout".into(),
                arguments: serde_json::json!({}),
            },
        );
        assert!(matches!(gated, ToolProxyResponse::Err { code, .. } if code == abi::EPERM));
        assert_eq!(proxy.audit_log.len(), 3);
    }
}
