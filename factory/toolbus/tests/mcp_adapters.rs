use factory_toolbus::adapters::{category_plugins, contract_test, require_ready, McpCategory};
use factory_toolbus::proxy::{LocalToolExecutor, ToolExecutor};
use factory_toolbus::{ToolPlugin, ToolRegistry, ToolRoot, ToolTransport};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const TOOLS_BIN: &str = env!("CARGO_BIN_EXE_rongos-mcp-tools");

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn temp_ws(tag: &str) -> PathBuf {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        ^ u128::from(NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed));
    let path = std::env::temp_dir().join(format!("rongos-mcp-adapters-{tag}-{id}"));
    fs::create_dir_all(&path).unwrap();
    path
}

fn write_fixture(ws: &Path, category: McpCategory) {
    let mcp = ws.join("mcp");
    fs::create_dir_all(&mcp).unwrap();
    let (file, content): (&str, Value) = match category {
        McpCategory::Requirement => (
            "requirements.json",
            json!([
                { "id": "r1", "title": "requirement one" },
                { "id": "r2", "title": "requirement two" }
            ]),
        ),
        McpCategory::Component => (
            "components.json",
            json!([{ "id": "c1", "name": "component one" }]),
        ),
        McpCategory::Pipeline => (
            "pipelines.json",
            json!([{ "id": "r1", "status": "running" }]),
        ),
        McpCategory::Test => (
            "tests.json",
            json!([{ "id": "unit", "passed": true }]),
        ),
        McpCategory::Task => (
            "tasks.json",
            json!([
                { "id": "t1", "owner": "alice" },
                { "id": "t2", "owner": "bob" },
                { "id": "t3", "owner": "alice" }
            ]),
        ),
    };
    fs::write(mcp.join(file), serde_json::to_vec(&content).unwrap()).unwrap();
}

fn plugin_for(category: McpCategory) -> ToolPlugin {
    category_plugins(TOOLS_BIN)
        .into_iter()
        .find(|plugin| plugin.slot == category.slot())
        .expect("五类模板应包含该类别")
}

fn assert_populated_report(report: &factory_toolbus::adapters::ContractReport, category: McpCategory) {
    assert_eq!(report.slot, category.slot());
    assert!(report.initialize, "{category:?}: {}", report.detail);
    assert!(report.tools_list, "{category:?}: {}", report.detail);
    assert!(report.call_ok, "{category:?}: {}", report.detail);
    assert!(report.deny_receipt, "{category:?}: {}", report.detail);
    match category {
        // 需求类与任务类的 failure_args 在已布置 fixture 的 workspace 上不会返回 error：
        // 需求工具无参数（同一调用成功），任务工具按未知 owner 过滤为空列表。
        McpCategory::Requirement | McpCategory::Task => {
            assert!(!report.failure_receipt, "{category:?}: {}", report.detail);
            assert!(report.detail.contains("故障回执不符"), "{}", report.detail);
        }
        _ => {
            assert!(report.failure_receipt, "{category:?}: {}", report.detail);
            assert_eq!(report.detail, "ok");
        }
    }
}

#[test]
fn category_plugins_are_unique_and_registerable() {
    let plugins = category_plugins(TOOLS_BIN);
    assert_eq!(plugins.len(), 5);
    let mut slots = std::collections::BTreeSet::new();
    let mut ids = std::collections::BTreeSet::new();
    let mut registry = ToolRegistry::default();
    for plugin in &plugins {
        assert!(slots.insert(plugin.slot.clone()), "duplicate slot {}", plugin.slot);
        assert!(ids.insert(plugin.id.clone()), "duplicate id {}", plugin.id);
        assert_eq!(plugin.version, "1.0.0");
        assert!(plugin.policy.read_only);
        assert!(!plugin.policy.requires_approval);
        assert_eq!(plugin.policy.default_wall_ms, 30_000);
        match &plugin.transport {
            ToolTransport::McpStdio { command, args, env, root } => {
                assert_eq!(command, TOOLS_BIN);
                assert!(args.is_empty());
                assert!(env.is_empty());
                assert_eq!(root, &ToolRoot::Workspace);
            }
            other => panic!("unexpected transport {other:?}"),
        }
    }
    for category in McpCategory::all() {
        let plugin = plugin_for(category);
        assert_eq!(plugin.slot, category.slot());
        assert_eq!(plugin.id, category.plugin_id());
        assert_eq!(plugin.methods.len(), 1);
        assert_eq!(plugin.methods[0].name, category.method());
        registry.register(plugin).unwrap();
    }
    assert_eq!(registry.list().len(), 5);
    for category in McpCategory::all() {
        assert_eq!(registry.get_slot(category.slot()).unwrap().id, category.plugin_id());
    }
}

#[test]
fn five_categories_pass_contract_test_with_real_stdio_service() {
    for category in McpCategory::all() {
        let ws = temp_ws(category.label());
        write_fixture(&ws, category);
        let plugin = plugin_for(category);
        let report = contract_test(
            &plugin,
            &ws,
            &category.sample_args(),
            &category.failure_args(),
        );
        assert_populated_report(&report, category);
        fs::remove_dir_all(&ws).unwrap();
    }
}

#[test]
fn missing_store_is_a_failure_receipt_for_requirement_and_task() {
    for category in [McpCategory::Requirement, McpCategory::Task] {
        let empty = temp_ws(&format!("empty-{}", category.label()));
        let plugin = plugin_for(category);
        let report = contract_test(
            &plugin,
            &empty,
            &category.sample_args(),
            &category.failure_args(),
        );
        assert_eq!(report.slot, category.slot());
        assert!(report.initialize, "{category:?}: {}", report.detail);
        assert!(report.tools_list, "{category:?}: {}", report.detail);
        assert!(report.deny_receipt, "{category:?}: {}", report.detail);
        assert!(report.failure_receipt, "{category:?}: {}", report.detail);
        assert!(!report.call_ok, "{category:?}: {}", report.detail);
        assert!(report.detail.contains("error"), "{category:?}: {}", report.detail);
        fs::remove_dir_all(&empty).unwrap();
    }
}

#[test]
fn replacement_in_same_slot_still_passes_contract_and_require_ready_blocks_missing_tools() {
    let mut registry = ToolRegistry::default();
    for category in McpCategory::all() {
        registry.register(plugin_for(category)).unwrap();
    }
    let all_slots: Vec<&str> = McpCategory::all().iter().map(|c| c.slot()).collect();
    require_ready(&registry, &all_slots).unwrap();

    let mut partial = ToolRegistry::default();
    for category in McpCategory::all() {
        if category != McpCategory::Test {
            partial.register(plugin_for(category)).unwrap();
        }
    }
    let err = require_ready(&partial, &all_slots).unwrap_err();
    assert!(err.contains("工具缺失"), "{err}");
    assert!(err.contains("mcp.test"), "{err}");

    // 同槽替换后端：同 slot、不同 id/name、同方法/schema、同一二进制
    for category in McpCategory::all() {
        let ws = temp_ws(&format!("swap-{}", category.label()));
        write_fixture(&ws, category);
        let mut replacement = plugin_for(category);
        replacement.id = format!("{}-v2", category.plugin_id());
        replacement.name = format!("MCP {} v2", category.label());
        registry.register(replacement.clone()).unwrap();
        assert_eq!(
            registry.get_slot(category.slot()).unwrap().id,
            format!("{}-v2", category.plugin_id())
        );
        let report = contract_test(
            &replacement,
            &ws,
            &category.sample_args(),
            &category.failure_args(),
        );
        assert_populated_report(&report, category);
        require_ready(&registry, &[category.slot()]).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }
}

#[test]
fn mcp_tool_outputs_follow_store_contract_and_enforce_size_cap() {
    let ws = temp_ws("outputs");
    for category in McpCategory::all() {
        write_fixture(&ws, category);
    }
    let executor = LocalToolExecutor;

    let requirements = executor
        .execute(
            &plugin_for(McpCategory::Requirement),
            "mcp_requirement_list",
            &json!({}),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(requirements["count"], json!(2));
    assert_eq!(requirements["items"][0]["id"], json!("r1"));

    let component = executor
        .execute(
            &plugin_for(McpCategory::Component),
            "mcp_component_inspect",
            &json!({ "component_id": "c1" }),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(component["component"]["name"], json!("component one"));

    let pipeline = executor
        .execute(
            &plugin_for(McpCategory::Pipeline),
            "mcp_pipeline_status",
            &json!({ "run_id": "r1" }),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(pipeline["run"]["status"], json!("running"));

    let test_report = executor
        .execute(
            &plugin_for(McpCategory::Test),
            "mcp_test_report",
            &json!({ "suite": "unit" }),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(test_report["report"]["passed"], json!(true));

    let alice = executor
        .execute(
            &plugin_for(McpCategory::Task),
            "mcp_task_list",
            &json!({ "owner": "alice" }),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(alice["count"], json!(2));
    assert_eq!(alice["tasks"].as_array().unwrap().len(), 2);
    let nobody = executor
        .execute(
            &plugin_for(McpCategory::Task),
            "mcp_task_list",
            &json!({ "owner": "nobody" }),
            Some(&ws),
        )
        .unwrap();
    assert_eq!(nobody["count"], json!(0));
    assert!(nobody["tasks"].as_array().unwrap().is_empty());

    for (category, method, args, needle) in [
        (
            McpCategory::Component,
            "mcp_component_inspect",
            json!({ "component_id": "missing" }),
            "component not found: missing",
        ),
        (
            McpCategory::Pipeline,
            "mcp_pipeline_status",
            json!({ "run_id": "missing" }),
            "pipeline run not found: missing",
        ),
        (
            McpCategory::Test,
            "mcp_test_report",
            json!({ "suite": "missing" }),
            "test suite not found: missing",
        ),
    ] {
        let out = executor
            .execute(&plugin_for(category), method, &args, Some(&ws))
            .unwrap();
        let err = out["error"].as_str().expect("缺失实体必须返回 error");
        assert_eq!(err, needle);
    }

    let empty = temp_ws("empty-output");
    let missing_req = executor
        .execute(
            &plugin_for(McpCategory::Requirement),
            "mcp_requirement_list",
            &json!({}),
            Some(&empty),
        )
        .unwrap();
    assert_eq!(missing_req["error"], json!("mcp requirement store missing"));
    let missing_task = executor
        .execute(
            &plugin_for(McpCategory::Task),
            "mcp_task_list",
            &json!({ "owner": "alice" }),
            Some(&empty),
        )
        .unwrap();
    assert_eq!(missing_task["error"], json!("mcp task store missing"));
    fs::remove_dir_all(&empty).unwrap();

    // 单文件读取上限 1 MiB
    let oversize = format!("[{{\"id\":\"unit\",\"pad\":\"{}\"}}]", "a".repeat(1024 * 1024));
    fs::write(ws.join("mcp/tests.json"), oversize).unwrap();
    let capped = executor
        .execute(
            &plugin_for(McpCategory::Test),
            "mcp_test_report",
            &json!({ "suite": "unit" }),
            Some(&ws),
        )
        .unwrap();
    assert!(
        capped["error"].as_str().unwrap_or("").contains("1 MiB"),
        "{capped}"
    );
    fs::remove_dir_all(&ws).unwrap();
}
