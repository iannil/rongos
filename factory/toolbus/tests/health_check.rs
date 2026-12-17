//! 健康检查：initialize 之后核对 tools/list 是否覆盖插件声明的方法，探活受限时约束。

use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use std::collections::BTreeMap;
use std::time::Duration;

const TOOLS_BIN: &str = env!("CARGO_BIN_EXE_rongos-mcp-tools");

fn plugin(command: &str, args: Vec<String>, methods: &[&str], wall_ms: u64) -> ToolPlugin {
    ToolPlugin {
        id: "h".into(),
        name: "h".into(),
        stage: factory_core::roles::Stage::DevBuild,
        slot: "x.y".into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: command.into(),
            args,
            env: BTreeMap::new(),
            root: ToolRoot::Workspace,
        },
        policy: ToolPolicy { default_wall_ms: wall_ms, ..ToolPolicy::default() },
        methods: methods
            .iter()
            .map(|name| ToolMethod {
                name: (*name).into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
            })
            .collect(),
    }
}

#[test]
fn health_check_requires_server_to_expose_declared_methods() {
    let ok = plugin(TOOLS_BIN, vec![], &["kb_search", "secret_scan"], 15_000).health_check();
    assert!(ok.healthy, "{}", ok.detail);

    let missing = plugin(TOOLS_BIN, vec![], &["kb_search", "run_tests"], 15_000).health_check();
    assert!(!missing.healthy);
    assert!(missing.detail.contains("run_tests"), "{}", missing.detail);
}

#[test]
fn health_check_obeys_wall_clock_limit() {
    let start = std::time::Instant::now();
    let slow = plugin("/bin/sleep", vec!["30".into()], &["noop"], 300).health_check();
    assert!(!slow.healthy);
    assert!(slow.detail.contains("超时"), "{}", slow.detail);
    assert!(start.elapsed() < Duration::from_secs(5));
}
