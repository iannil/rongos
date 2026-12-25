//! 需求、构件、流水线、测试、任务五类 MCP 适配：线模板插件与真实契约回归。
//!
//! 每类对应 `rongos-mcp-tools` 的一个真实 MCP stdio 工具；契约测试走真实
//! initialize/tools/list/tools/call，并验证拒绝回执与故障回执。

use crate::proxy::{
    probe_mcp_stdio, wall_limit_ms, LocalToolExecutor, ToolProxyEngine,
};
use crate::{
    MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolProxyRequest, ToolProxyResponse,
    ToolRegistry, ToolRoot, ToolTransport,
};
use factory_core::roles::Stage;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum McpCategory {
    Requirement,
    Component,
    Pipeline,
    Test,
    Task,
}

impl McpCategory {
    pub fn label(self) -> &'static str {
        match self {
            McpCategory::Requirement => "requirement",
            McpCategory::Component => "component",
            McpCategory::Pipeline => "pipeline",
            McpCategory::Test => "test",
            McpCategory::Task => "task",
        }
    }

    pub fn slot(self) -> &'static str {
        match self {
            McpCategory::Requirement => "mcp.requirement",
            McpCategory::Component => "mcp.component",
            McpCategory::Pipeline => "mcp.pipeline",
            McpCategory::Test => "mcp.test",
            McpCategory::Task => "mcp.task",
        }
    }

    pub fn plugin_id(self) -> &'static str {
        match self {
            McpCategory::Requirement => "mcp-requirement",
            McpCategory::Component => "mcp-component",
            McpCategory::Pipeline => "mcp-pipeline",
            McpCategory::Test => "mcp-test",
            McpCategory::Task => "mcp-task",
        }
    }

    pub fn method(self) -> &'static str {
        match self {
            McpCategory::Requirement => "mcp_requirement_list",
            McpCategory::Component => "mcp_component_inspect",
            McpCategory::Pipeline => "mcp_pipeline_status",
            McpCategory::Test => "mcp_test_report",
            McpCategory::Task => "mcp_task_list",
        }
    }

    pub fn stage(self) -> Stage {
        match self {
            McpCategory::Requirement => Stage::ProjectMgmt,
            McpCategory::Component => Stage::ArchDesign,
            McpCategory::Pipeline => Stage::DevBuild,
            McpCategory::Test => Stage::QualityVerify,
            McpCategory::Task => Stage::ProjectMgmt,
        }
    }

    pub fn sample_args(self) -> Value {
        match self {
            McpCategory::Requirement => json!({}),
            McpCategory::Component => json!({ "component_id": "c1" }),
            McpCategory::Pipeline => json!({ "run_id": "r1" }),
            McpCategory::Test => json!({ "suite": "unit" }),
            McpCategory::Task => json!({ "owner": "alice" }),
        }
    }

    pub fn failure_args(self) -> Value {
        match self {
            McpCategory::Requirement => json!({}),
            McpCategory::Component => json!({ "component_id": "missing" }),
            McpCategory::Pipeline => json!({ "run_id": "missing" }),
            McpCategory::Test => json!({ "suite": "missing" }),
            McpCategory::Task => json!({ "owner": "nobody" }),
        }
    }

    pub fn all() -> [McpCategory; 5] {
        [
            McpCategory::Requirement,
            McpCategory::Component,
            McpCategory::Pipeline,
            McpCategory::Test,
            McpCategory::Task,
        ]
    }

    fn param_name(self) -> Option<&'static str> {
        match self {
            McpCategory::Requirement => None,
            McpCategory::Component => Some("component_id"),
            McpCategory::Pipeline => Some("run_id"),
            McpCategory::Test => Some("suite"),
            McpCategory::Task => Some("owner"),
        }
    }

    fn args_schema(self) -> Value {
        match self.param_name() {
            None => json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }),
            Some(name) => {
                let mut props = serde_json::Map::new();
                props.insert(name.to_string(), json!({ "type": "string" }));
                json!({
                    "type": "object",
                    "required": [name],
                    "additionalProperties": false,
                    "properties": props
                })
            }
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            McpCategory::Requirement => "MCP Requirement",
            McpCategory::Component => "MCP Component",
            McpCategory::Pipeline => "MCP Pipeline",
            McpCategory::Test => "MCP Test",
            McpCategory::Task => "MCP Task",
        }
    }
}

/// 五类 MCP 线模板插件：均指向同一个 `rongos-mcp-tools` 二进制，只读、无需审批。
pub fn category_plugins(tools_bin: &str) -> Vec<ToolPlugin> {
    McpCategory::all()
        .into_iter()
        .map(|category| ToolPlugin {
            id: category.plugin_id().to_string(),
            name: category.display_name().to_string(),
            stage: category.stage(),
            slot: category.slot().to_string(),
            version: "1.0.0".to_string(),
            transport: ToolTransport::McpStdio {
                command: tools_bin.to_string(),
                args: Vec::new(),
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy {
                read_only: true,
                requires_approval: false,
                default_wall_ms: 30_000,
            },
            methods: vec![ToolMethod {
                name: category.method().to_string(),
                kind: MethodKind::Read,
                path_args: Vec::new(),
                url_args: Vec::new(),
                url_allowlist: Vec::new(),
                args_schema: category.args_schema(),
            }],
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractReport {
    pub slot: String,
    pub initialize: bool,
    pub tools_list: bool,
    pub call_ok: bool,
    pub deny_receipt: bool,
    pub failure_receipt: bool,
    pub detail: String,
}

/// 对真实插件执行契约回归：initialize + tools/list、tools/call 成功、拒绝回执、故障回执。
pub fn contract_test(
    plugin: &ToolPlugin,
    workspace: &Path,
    args: &Value,
    missing_args: &Value,
) -> ContractReport {
    let mut report = ContractReport {
        slot: plugin.slot.clone(),
        initialize: false,
        tools_list: false,
        call_ok: false,
        deny_receipt: false,
        failure_receipt: false,
        detail: String::new(),
    };
    let mut problems: Vec<String> = Vec::new();

    match &plugin.transport {
        ToolTransport::McpStdio { command, args: targs, env, .. } => {
            match probe_mcp_stdio(
                command,
                targs,
                env,
                Duration::from_millis(wall_limit_ms(plugin)),
            ) {
                Ok((_server_name, server_tools)) => {
                    report.initialize = true;
                    let missing: Vec<&str> = plugin
                        .methods
                        .iter()
                        .map(|m| m.name.as_str())
                        .filter(|name| !server_tools.contains(*name))
                        .collect();
                    if missing.is_empty() {
                        report.tools_list = true;
                    } else {
                        problems.push(format!("tools/list 缺少已声明方法: {missing:?}"));
                    }
                }
                Err(e) => problems.push(format!("initialize/tools/list 失败: {e}")),
            }
        }
        other => {
            problems.push(format!("contract_test 仅支持 mcp_stdio transport: {other:?}"));
            report.detail = problems.join("; ");
            return report;
        }
    }

    let mut registry = ToolRegistry::default();
    if let Err(e) = registry.register(plugin.clone()) {
        problems.push(format!("插件注册失败: {e}"));
        report.detail = problems.join("; ");
        return report;
    }
    let Some(first_method) = plugin.methods.first() else {
        problems.push("插件未声明任何方法".into());
        report.detail = problems.join("; ");
        return report;
    };
    let method_name = first_method.name.clone();
    let slot = plugin.slot.clone();

    let mut proxy = ToolProxyEngine::new(LocalToolExecutor);
    proxy.grant(1, [slot.clone()], workspace.to_path_buf());

    // 2. tools/call 成功
    let ok_resp = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 1,
            slot: slot.clone(),
            method: method_name.clone(),
            arguments: args.clone(),
        },
    );
    match &ok_resp {
        ToolProxyResponse::Result { ok: true, output } if output.get("error").is_none() => {
            report.call_ok = true;
        }
        ToolProxyResponse::Result { output, .. } => {
            problems.push(format!("tools/call 成功路径返回 error: {output}"));
        }
        ToolProxyResponse::Err { code, message } => {
            problems.push(format!("tools/call 成功路径被拒 ({code}): {message}"));
        }
        ToolProxyResponse::Tools(_) => {
            problems.push("tools/call 返回了 Tools 响应".into());
        }
    }
    let _ = proxy.drain_new_audit();

    // 3. 拒绝回执：未声明方法 → EPERM + 审计 undeclared_method
    let deny_resp = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 1,
            slot: slot.clone(),
            method: "__undeclared__".to_string(),
            arguments: json!({}),
        },
    );
    let denied_code = matches!(&deny_resp, ToolProxyResponse::Err { code, .. } if *code == abi::EPERM);
    let deny_audits = proxy.drain_new_audit();
    let deny_entry = deny_audits
        .iter()
        .any(|entry| !entry.allowed && entry.deny_reason == "undeclared_method");
    if denied_code && deny_entry {
        report.deny_receipt = true;
    } else {
        problems.push(format!(
            "拒绝回执不符: resp={deny_resp:?}, audits={deny_audits:?}"
        ));
    }

    // 4. 故障回执：业务失败由工具返回 {"error": ...}，代理记为已放行调用
    let fail_resp = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 1,
            slot: slot.clone(),
            method: method_name.clone(),
            arguments: missing_args.clone(),
        },
    );
    let fail_audits = proxy.drain_new_audit();
    let output_error = match &fail_resp {
        ToolProxyResponse::Result { output, .. } => output
            .get("error")
            .and_then(Value::as_str)
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        _ => false,
    };
    let audit_ok = fail_audits.len() == 1
        && fail_audits[0].method == method_name
        && (fail_audits[0].deny_reason.is_empty() || fail_audits[0].deny_reason == "tool_error");
    if output_error && audit_ok {
        report.failure_receipt = true;
    } else {
        problems.push(format!(
            "故障回执不符: resp={fail_resp:?}, audits={fail_audits:?}"
        ));
    }

    report.detail = if problems.is_empty() {
        "ok".to_string()
    } else {
        problems.join("; ")
    };
    report
}

/// 启动前检查必需槽位是否齐备；缺任一槽位即阻止开工。
pub fn require_ready(registry: &ToolRegistry, required_slots: &[&str]) -> Result<(), String> {
    for slot in required_slots {
        if registry.get_slot(slot).is_none() {
            return Err(format!("工具缺失: {slot}，阻止开工"));
        }
    }
    Ok(())
}
