//! 特色分厂标准产线工具包：四个槽位，全部显式声明方法。
//! 所有插件均指向真实编译产物 `rongos-mcp-tools` / `mcp-fs-git`（可通过 `RONGOS_BIN_DIR` 指定路径）。

use crate::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use factory_core::lines::LineKind;
use factory_core::roles::Stage;
use std::collections::BTreeMap;

fn bin_path(name: &str) -> String {
    let dir = std::env::var("RONGOS_BIN_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/bin".into());
    format!("{}/{name}", dir.trim_end_matches('/'))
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

fn stdio(command: String) -> ToolTransport {
    ToolTransport::McpStdio {
        command,
        args: vec![],
        env: BTreeMap::new(),
        root: ToolRoot::Workspace,
    }
}

/// 特色分厂 (A) — ② 嵌入式生产线标准工具包
pub fn embedded_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let tools_bin_extra = tools_bin.clone();
    vec![
        ToolPlugin {
            id: "emb-arch-validate".into(),
            name: "嵌入式架构与模型规范校验".into(),
            stage: Stage::ArchDesign,
            slot: "emb.codegen".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin.clone()),
            policy: ToolPolicy { read_only: true, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "arch_validate",
                MethodKind::Read,
                &["path"],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["path"], "additionalProperties": false,
                    "properties": { "path": { "type": "string" } }
                }),
            )],
        },
        ToolPlugin {
            id: "emb-firmware-packager".into(),
            name: "ELF 校验与 A/B 回滚固件打包".into(),
            stage: Stage::OpsMaintain,
            slot: "emb.sim".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin),
            policy: ToolPolicy { read_only: false, default_wall_ms: 180_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_package_firmware",
                MethodKind::Write,
                &["binary_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                    "properties": { "binary_path": { "type": "string" }, "output_dir": { "type": "string" } }
                }),
            )],
        },
        ToolPlugin {
            id: "emb-model-codegen".into(),
            name: "模型生成与元素映射".into(),
            stage: Stage::ArchDesign,
            slot: "emb.model".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin_extra.clone()),
            policy: ToolPolicy { read_only: false, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_model_codegen",
                MethodKind::Write,
                &["model_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["model_path", "output_dir"], "additionalProperties": false,
                    "properties": {
                        "model_path": { "type": "string" },
                        "output_dir": { "type": "string" }
                    }
                }),
            )],
        },
        ToolPlugin {
            id: "emb-cross-compile".into(),
            name: "交叉编译记录与目标架构校验".into(),
            stage: Stage::DevBuild,
            slot: "emb.cross_compile".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin_extra.clone()),
            policy: ToolPolicy { read_only: false, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_cross_compile_record",
                MethodKind::Write,
                &["binary_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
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
                }),
            )],
        },
        ToolPlugin {
            id: "emb-simulate".into(),
            name: "仿真执行记录".into(),
            stage: Stage::QualityVerify,
            slot: "emb.simulate".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin_extra.clone()),
            policy: ToolPolicy { read_only: false, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_simulate_record",
                MethodKind::Write,
                &["firmware_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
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
                }),
            )],
        },
        ToolPlugin {
            id: "emb-board-test".into(),
            name: "授权试验板单元与集成验收记录".into(),
            stage: Stage::QualityVerify,
            slot: "emb.hil".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin_extra),
            policy: ToolPolicy { read_only: false, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "emb_board_test_record",
                MethodKind::Write,
                &["firmware_path", "output_dir"],
                &[],
                &[],
                serde_json::json!({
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
                }),
            )],
        },
    ]
}

/// 特色分厂 (B) — ③ 构件式生产线标准工具包
pub fn component_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let git_bin = bin_path("mcp-fs-git");
    vec![
        ToolPlugin {
            id: "comp-repo-dev".into(),
            name: "构件开发与仓库检视".into(),
            stage: Stage::DevBuild,
            slot: "comp.ai_dev".into(),
            version: "0.3.0".into(),
            transport: ToolTransport::McpStdio {
                command: git_bin,
                args: vec![],
                env: BTreeMap::new(),
                root: ToolRoot::Workspace,
            },
            policy: ToolPolicy { read_only: true, default_wall_ms: 60_000, ..ToolPolicy::default() },
            methods: vec![method(
                "repo_search",
                MethodKind::Read,
                &[],
                &[],
                &[],
                serde_json::json!({
                    "type": "object", "required": ["pattern"], "additionalProperties": false,
                    "properties": { "pattern": { "type": "string" } }
                }),
            )],
        },
        ToolPlugin {
            id: "comp-runtime-observe".into(),
            name: "应用一体化运行探活观测".into(),
            stage: Stage::OpsMaintain,
            slot: "comp.observe".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin),
            policy: ToolPolicy { read_only: true, default_wall_ms: 30_000, ..ToolPolicy::default() },
            methods: vec![method(
                "health_probe",
                MethodKind::Read,
                &[],
                &["url"],
                &["http://127.0.0.1:9108/", "http://127.0.0.1:9109/", "http://127.0.0.1:9110/healthz"],
                serde_json::json!({
                    "type": "object", "required": ["url"], "additionalProperties": false,
                    "properties": { "url": { "type": "string" } }
                }),
            )],
        },
    ]
}

pub fn plugins_for_line(kind: LineKind) -> Vec<ToolPlugin> {
    match kind {
        LineKind::Main => vec![],
        LineKind::Embedded => embedded_line_plugins(),
        LineKind::Component => component_line_plugins(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ToolRegistry;

    #[test]
    fn line_packs_register_cleanly() {
        let mut reg = ToolRegistry::default();
        for p in plugins_for_line(LineKind::Embedded) {
            reg.register(p).unwrap();
        }
        assert!(reg.get_slot("emb.codegen").is_some());
        assert!(reg.get_slot("emb.sim").is_some());
        assert!(reg.get_slot("emb.model").is_some());
        assert!(reg.get_slot("emb.cross_compile").is_some());
        assert!(reg.get_slot("emb.simulate").is_some());
        assert!(reg.get_slot("emb.hil").is_some());
        assert!(reg.get_slot("emb.ut").is_none());
        assert_eq!(reg.get_slot("emb.model").unwrap().id, "emb-model-codegen");
        assert_eq!(reg.get_slot("emb.model").unwrap().stage, Stage::ArchDesign);
        assert_eq!(reg.get_slot("emb.cross_compile").unwrap().id, "emb-cross-compile");
        assert_eq!(reg.get_slot("emb.cross_compile").unwrap().stage, Stage::DevBuild);
        assert_eq!(reg.get_slot("emb.simulate").unwrap().id, "emb-simulate");
        assert_eq!(reg.get_slot("emb.simulate").unwrap().stage, Stage::QualityVerify);
        assert_eq!(reg.get_slot("emb.hil").unwrap().id, "emb-board-test");
        assert_eq!(reg.get_slot("emb.hil").unwrap().stage, Stage::QualityVerify);

        for p in plugins_for_line(LineKind::Component) {
            reg.register(p).unwrap();
        }
        assert!(reg.get_slot("comp.ai_dev").is_some());
        assert!(reg.get_slot("comp.observe").is_some());
        assert!(reg.get_slot("comp.ai_assemble").is_none());
        assert!(reg.get_slot("comp.deploy").is_none());
    }
}
