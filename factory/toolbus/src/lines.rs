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

fn default_root() -> String {
    std::env::var("RONGOS_WORKSPACE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/var/lib/rongos/workspaces".into())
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

fn stdio(command: String, root: String) -> ToolTransport {
    ToolTransport::McpStdio {
        command,
        args: vec!["--root".into(), root.clone()],
        env: BTreeMap::new(),
        root: ToolRoot::Fixed(root),
    }
}

/// 特色分厂 (A) — ② 嵌入式生产线标准工具包
pub fn embedded_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let root = default_root();
    vec![
        ToolPlugin {
            id: "emb-arch-validate".into(),
            name: "嵌入式架构与模型规范校验".into(),
            stage: Stage::ArchDesign,
            slot: "emb.codegen".into(),
            version: "0.3.0".into(),
            transport: stdio(tools_bin.clone(), root.clone()),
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
            transport: stdio(tools_bin, root),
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
    ]
}

/// 特色分厂 (B) — ③ 构件式生产线标准工具包
pub fn component_line_plugins() -> Vec<ToolPlugin> {
    let tools_bin = bin_path("rongos-mcp-tools");
    let git_bin = bin_path("mcp-fs-git");
    let root = default_root();
    vec![
        ToolPlugin {
            id: "comp-repo-dev".into(),
            name: "构件开发与仓库检视".into(),
            stage: Stage::DevBuild,
            slot: "comp.ai_dev".into(),
            version: "0.3.0".into(),
            transport: ToolTransport::McpStdio {
                command: git_bin,
                args: vec!["--repo".into(), root.clone()],
                env: BTreeMap::new(),
                root: ToolRoot::Fixed(root.clone()),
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
            transport: stdio(tools_bin, root),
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
        assert!(reg.get_slot("emb.cross_compile").is_none());
        assert!(reg.get_slot("emb.ut").is_none());

        for p in plugins_for_line(LineKind::Component) {
            reg.register(p).unwrap();
        }
        assert!(reg.get_slot("comp.ai_dev").is_some());
        assert!(reg.get_slot("comp.observe").is_some());
        assert!(reg.get_slot("comp.ai_assemble").is_none());
        assert!(reg.get_slot("comp.deploy").is_none());
    }
}
