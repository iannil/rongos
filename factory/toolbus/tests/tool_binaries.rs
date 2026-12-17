//! 两个 MCP Server 的行为测试：没有命令执行方法、路径不越界、摘要正确、不跟随符号链接。

use factory_toolbus::proxy::{LocalToolExecutor, ToolExecutor};
use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const TOOLS_BIN: &str = env!("CARGO_BIN_EXE_rongos-mcp-tools");
const FS_GIT_BIN: &str = env!("CARGO_BIN_EXE_mcp-fs-git");

fn call(bin: &str, method: &str, arguments: serde_json::Value, root: &Path) -> serde_json::Value {
    let plugin = ToolPlugin {
        id: "t".into(),
        name: "t".into(),
        stage: factory_core::roles::Stage::DevBuild,
        slot: "x.y".into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: bin.into(),
            args: vec![],
            env: BTreeMap::new(),
            root: ToolRoot::Fixed(root.to_string_lossy().into_owned()),
        },
        policy: ToolPolicy { default_wall_ms: 15_000, ..ToolPolicy::default() },
        methods: vec![ToolMethod {
            name: method.into(),
            kind: MethodKind::Read,
            path_args: vec![],
            url_args: vec![],
            url_allowlist: vec![],
            args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
        }],
    };
    LocalToolExecutor
        .execute(&plugin, method, &arguments, Some(root))
        .unwrap_or_else(|e| panic!("{method} 调用失败: {e}"))
}

fn fixture(tag: &str) -> (PathBuf, PathBuf) {
    let base = std::env::temp_dir().join(format!("rongos-toolbin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    (base, root.canonicalize().unwrap())
}

fn elf_x86_64() -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf
}

#[test]
fn command_execution_methods_are_gone() {
    let (base, root) = fixture("nocmd");
    let r = call(TOOLS_BIN, "run_tests", serde_json::json!({ "command": "id -un" }), &root);
    assert!(r["error"].as_str().unwrap_or("").contains("unknown tool: run_tests"), "{r}");
    let g = call(FS_GIT_BIN, "git_status", serde_json::json!({}), &root);
    assert!(g["content"][0]["text"].as_str().unwrap_or("").contains("unknown tool: git_status"), "{g}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn firmware_packaging_uses_pure_rust_sha256() {
    let (base, root) = fixture("fw");
    let elf = elf_x86_64();
    std::fs::write(root.join("payload.elf"), &elf).unwrap();
    let out = call(
        TOOLS_BIN,
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "payload.elf", "output_dir": "fw" }),
        &root,
    );
    assert_eq!(out["ok"], serde_json::json!(true), "{out}");
    assert_eq!(out["arch"], serde_json::json!("x86_64"));
    let sums = std::fs::read_to_string(root.join("fw/SHA256SUMS")).unwrap();
    let expected = format!("{}  payload.elf\n", factory_toolbus::sha256::sha256_hex(&elf));
    assert_eq!(sums, expected);
    let ab = std::fs::read_to_string(root.join("fw/ab-slot.json")).unwrap();
    assert!(ab.contains("\"rollback_max_failures\": 3"), "{ab}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn path_args_outside_root_are_rejected_by_the_tool_itself() {
    let (base, root) = fixture("paths");
    let v = call(TOOLS_BIN, "arch_validate", serde_json::json!({ "path": "/etc/hosts" }), &root);
    assert_eq!(v["passed"], serde_json::json!(false));
    assert!(v["violations"][0].as_str().unwrap_or("").contains("路径被拒绝"), "{v}");
    let f = call(
        TOOLS_BIN,
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "/bin/sh", "output_dir": "fw" }),
        &root,
    );
    assert_eq!(f["ok"], serde_json::json!(false), "{f}");
    assert!(!root.join("fw").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn scanners_do_not_follow_symlinks() {
    let (base, root) = fixture("symlink");
    let outside = base.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("leak.env"), "API_KEY=sk-OUTSIDE-ROOT\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
    let s = call(TOOLS_BIN, "secret_scan", serde_json::json!({}), &root);
    assert_eq!(s["clean"], serde_json::json!(true), "{s}");
    let k = call(TOOLS_BIN, "kb_search", serde_json::json!({ "query": "OUTSIDE-ROOT" }), &root);
    assert_eq!(k["count"], serde_json::json!(0), "{k}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn repo_search_reads_only_root_and_skips_symlinks() {
    let (base, root) = fixture("repo");
    std::fs::write(root.join("magic.rs"), "pub const MARKER: &str = \"RONGOS_P2_MAGIC\";\n").unwrap();
    let outside = base.join("outside.rs");
    std::fs::write(&outside, "RONGOS_P2_MAGIC\n").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("link.rs")).unwrap();
    let r = call(FS_GIT_BIN, "repo_search", serde_json::json!({ "pattern": "RONGOS_P2_MAGIC" }), &root);
    let text = r["content"][0]["text"].as_str().unwrap_or("");
    assert!(text.contains("magic.rs"), "{text}");
    assert!(!text.contains("link.rs"), "{text}");
    let _ = std::fs::remove_dir_all(&base);
}
