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

fn elf_aarch64() -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[18..20].copy_from_slice(&183u16.to_le_bytes());
    elf
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", factory_toolbus::sha256::sha256_hex(bytes))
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

#[test]
fn tools_list_matches_embedded_line_plugin_schemas() {
    use factory_toolbus::lines::embedded_line_plugins;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let mut child = Command::new(TOOLS_BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(stdin, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}}").unwrap();
        stdin.flush().unwrap();
    }
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    let tools = resp["result"]["tools"].as_array().unwrap();
    for plugin in embedded_line_plugins() {
        let method = &plugin.methods[0];
        let tool = tools
            .iter()
            .find(|t| t["name"] == method.name.as_str())
            .unwrap_or_else(|| panic!("tools/list 缺少 {}", method.name));
        assert_eq!(
            tool["inputSchema"], method.args_schema,
            "{} 的 inputSchema 与 lines.rs 声明不一致",
            method.name
        );
    }
}

#[test]
fn model_codegen_writes_deterministic_rust_and_supports_incremental_updates() {
    let (base, root) = fixture("codegen");
    let model = br#"{"elements":[{"id":"sensor-core","kind":"component"},{"id":"actuator","kind":"component"}]}"#;
    std::fs::write(root.join("model.json"), model).unwrap();
    let args = serde_json::json!({ "model_path": "model.json", "output_dir": "gen" });
    let out = call(TOOLS_BIN, "emb_model_codegen", args.clone(), &root);
    assert_eq!(out["ok"], serde_json::json!(true), "{out}");
    assert_eq!(out["model_digest"], serde_json::json!(digest(model)));
    assert_eq!(out["written"], serde_json::json!(["sensor-core", "actuator"]));
    assert_eq!(out["unchanged"], serde_json::json!([]));
    assert_eq!(out["generator"]["vendor"], "rongos");
    assert_eq!(out["generator"]["tool_id"], "rongos-mcp-tools");
    assert!(!out["generator"]["version"].as_str().unwrap().is_empty());

    let expected_sensor = "// generated from model element sensor-core (kind component)\n\
pub const ELEMENT_ID: &str = \"sensor-core\";\n\
pub const ELEMENT_KIND: &str = \"component\";\n";
    assert_eq!(
        std::fs::read_to_string(root.join("gen/sensor-core.rs")).unwrap(),
        expected_sensor
    );
    let map_text = std::fs::read_to_string(root.join("gen/model-map.json")).unwrap();
    assert_eq!(
        out["model_map_digest"],
        serde_json::json!(digest(map_text.as_bytes()))
    );
    let map: serde_json::Value = serde_json::from_str(&map_text).unwrap();
    assert_eq!(map["model_digest"], out["model_digest"]);
    assert_eq!(map["generator"], out["generator"]);
    assert_eq!(map["elements"]["sensor-core"]["file"], "sensor-core.rs");
    assert_eq!(map["elements"]["sensor-core"]["kind"], "component");
    assert_eq!(
        map["elements"]["sensor-core"]["digest"],
        serde_json::json!(digest(expected_sensor.as_bytes()))
    );
    assert!(map_text.starts_with("{\n  \"elements\": {"), "{map_text}");

    // 第二次相同输入：全部 unchanged，模型映射不重写（摘要一致）
    let again = call(TOOLS_BIN, "emb_model_codegen", args, &root);
    assert_eq!(again["written"], serde_json::json!([]));
    assert_eq!(again["unchanged"], serde_json::json!(["sensor-core", "actuator"]));
    assert_eq!(again["model_map_digest"], out["model_map_digest"]);

    // 只改一个元素的 kind：仅该文件 written，其余 unchanged
    let model2 = br#"{"elements":[{"id":"sensor-core","kind":"component"},{"id":"actuator","kind":"driver"}]}"#;
    std::fs::write(root.join("model.json"), model2).unwrap();
    let updated = call(
        TOOLS_BIN,
        "emb_model_codegen",
        serde_json::json!({ "model_path": "model.json", "output_dir": "gen" }),
        &root,
    );
    assert_eq!(updated["written"], serde_json::json!(["actuator"]));
    assert_eq!(updated["unchanged"], serde_json::json!(["sensor-core"]));

    // 非法模型一律 ok:false 且不创建输出目录
    let bad_cases = [
        ("bad-empty.json", br#"{"elements":[]}"#.as_slice(), "bad-empty"),
        (
            "bad-id.json",
            br#"{"elements":[{"id":"../x","kind":"component"}]}"#.as_slice(),
            "bad-id",
        ),
        (
            "bad-dup.json",
            br#"{"elements":[{"id":"a","kind":"component"},{"id":"a","kind":"component"}]}"#.as_slice(),
            "bad-dup",
        ),
        ("bad-json.json", br#"not-json"#.as_slice(), "bad-json"),
    ];
    for (model_file, content, out_dir) in bad_cases {
        std::fs::write(root.join(model_file), content).unwrap();
        let bad = call(
            TOOLS_BIN,
            "emb_model_codegen",
            serde_json::json!({ "model_path": model_file, "output_dir": out_dir }),
            &root,
        );
        assert_eq!(bad["ok"], serde_json::json!(false), "{bad}");
        assert!(
            bad["error"].as_str().unwrap_or("").starts_with("模型文件非法"),
            "{bad}"
        );
        assert!(!root.join(out_dir).exists(), "失败前不得创建 {out_dir}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cross_compile_record_validates_elf_target_and_never_writes_wrong_target() {
    let (base, root) = fixture("cross");
    let elf = elf_aarch64();
    std::fs::write(root.join("fw.elf"), &elf).unwrap();
    let base_args = |target: &str, out: &str| {
        serde_json::json!({
            "binary_path": "fw.elf",
            "output_dir": out,
            "source_commit": "deadbeef",
            "toolchain_vendor": "gcc",
            "toolchain_tool_id": "aarch64-linux-gnu-gcc",
            "toolchain_version": "12.1.0",
            "target_arch": target,
            "compile_args": ["-O2", "-ffreestanding"]
        })
    };
    let ok = call(TOOLS_BIN, "emb_cross_compile_record", base_args("aarch64", "rec"), &root);
    assert_eq!(ok["ok"], serde_json::json!(true), "{ok}");
    assert_eq!(ok["arch"], "aarch64");
    assert_eq!(ok["elf_arch"], "aarch64");
    assert_eq!(ok["target_arch"], "aarch64");
    assert_eq!(ok["image_digest"], serde_json::json!(digest(&elf)));
    assert_eq!(ok["build_record"], "build-record.json");
    let record_text = std::fs::read_to_string(root.join("rec/build-record.json")).unwrap();
    let record: serde_json::Value = serde_json::from_str(&record_text).unwrap();
    assert_eq!(record["source_commit"], "deadbeef");
    assert_eq!(record["toolchain"]["vendor"], "gcc");
    assert_eq!(record["toolchain"]["tool_id"], "aarch64-linux-gnu-gcc");
    assert_eq!(record["toolchain"]["version"], "12.1.0");
    assert_eq!(record["compile_args"], serde_json::json!(["-O2", "-ffreestanding"]));
    assert_eq!(record["target_arch"], "aarch64");
    assert_eq!(record["elf_arch"], "aarch64");
    assert_eq!(record["image_digest"], serde_json::json!(digest(&elf)));
    assert_eq!(record["size_bytes"], 64);
    assert_eq!(record["file"], "fw.elf");

    // 错目标架构：wrong-target，且不创建 output_dir、不写任何文件
    let wrong = call(
        TOOLS_BIN,
        "emb_cross_compile_record",
        base_args("x86_64", "bad-target"),
        &root,
    );
    assert_eq!(wrong["ok"], serde_json::json!(false), "{wrong}");
    assert_eq!(
        wrong["error"],
        "wrong-target: ELF 架构 aarch64 与声明目标架构 x86_64 不符"
    );
    assert!(!root.join("bad-target").exists());

    // 不支持的 e_machine
    let mut unknown = elf_aarch64();
    unknown[18..20].copy_from_slice(&40u16.to_le_bytes());
    std::fs::write(root.join("weird.elf"), &unknown).unwrap();
    let mut args = base_args("aarch64", "bad-arch");
    args["binary_path"] = serde_json::json!("weird.elf");
    let bad_arch = call(TOOLS_BIN, "emb_cross_compile_record", args, &root);
    assert_eq!(bad_arch["ok"], serde_json::json!(false), "{bad_arch}");
    assert!(bad_arch["error"].as_str().unwrap_or("").contains("e_machine=40"), "{bad_arch}");
    assert!(!root.join("bad-arch").exists());

    // 编译参数上界与空项
    let mut too_many = base_args("aarch64", "bad-many");
    too_many["compile_args"] = serde_json::json!(vec!["-O2"; 65]);
    let bad_many = call(TOOLS_BIN, "emb_cross_compile_record", too_many, &root);
    assert_eq!(bad_many["ok"], serde_json::json!(false), "{bad_many}");
    assert!(!root.join("bad-many").exists());
    let mut empty_arg = base_args("aarch64", "bad-empty-arg");
    empty_arg["compile_args"] = serde_json::json!([""]);
    let bad_empty = call(TOOLS_BIN, "emb_cross_compile_record", empty_arg, &root);
    assert_eq!(bad_empty["ok"], serde_json::json!(false), "{bad_empty}");
    assert!(!root.join("bad-empty-arg").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn simulate_record_checks_digest_and_records_elf_arch() {
    let (base, root) = fixture("sim");
    let elf = elf_aarch64();
    std::fs::write(root.join("fw.elf"), &elf).unwrap();
    let good_digest = digest(&elf);
    let args = |declared: &str, out: &str, path: &str| {
        serde_json::json!({
            "firmware_path": path,
            "output_dir": out,
            "firmware_digest": declared,
            "emulator_vendor": "qemu",
            "emulator_tool_id": "qemu-system-aarch64",
            "emulator_version": "8.0.0",
            "scenario": "boot-to-shell",
            "passed": true,
            "evidence_digest": "sha256:evidence-1"
        })
    };
    // 摘要不符：firmware-mismatch 且不写文件、不建目录
    let mismatch = call(
        TOOLS_BIN,
        "emb_simulate_record",
        args("sha256:deadbeef", "sim-bad", "fw.elf"),
        &root,
    );
    assert_eq!(mismatch["ok"], serde_json::json!(false), "{mismatch}");
    assert_eq!(
        mismatch["error"],
        format!("firmware-mismatch: 固件摘要与文件不符（声明 sha256:deadbeef，实测 {good_digest}）")
    );
    assert!(!root.join("sim-bad").exists());

    // 匹配：写 sim-record.json，elf_arch 从固件字节读取
    let ok = call(
        TOOLS_BIN,
        "emb_simulate_record",
        args(&good_digest, "sim-out", "fw.elf"),
        &root,
    );
    assert_eq!(ok["ok"], serde_json::json!(true), "{ok}");
    assert_eq!(ok["image_digest"], good_digest);
    assert_eq!(ok["sim_record"], "sim-record.json");
    let record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("sim-out/sim-record.json")).unwrap())
            .unwrap();
    assert_eq!(record["image_digest"], good_digest);
    assert_eq!(record["emulator"]["vendor"], "qemu");
    assert_eq!(record["emulator"]["tool_id"], "qemu-system-aarch64");
    assert_eq!(record["emulator"]["version"], "8.0.0");
    assert_eq!(record["scenario"], "boot-to-shell");
    assert_eq!(record["passed"], true);
    assert_eq!(record["evidence_digest"], "sha256:evidence-1");
    assert_eq!(record["elf_arch"], "aarch64");
    assert_eq!(record["size_bytes"], 64);

    // 非 ELF 固件：elf_arch 为 null
    let blob = b"not-an-elf-payload";
    std::fs::write(root.join("blob.bin"), blob).unwrap();
    let blob_digest = digest(blob);
    let mut blob_args = args(&blob_digest, "sim-blob", "blob.bin");
    blob_args["passed"] = serde_json::json!(false);
    let blob_out = call(TOOLS_BIN, "emb_simulate_record", blob_args, &root);
    assert_eq!(blob_out["ok"], serde_json::json!(true), "{blob_out}");
    let blob_record: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("sim-blob/sim-record.json")).unwrap(),
    )
    .unwrap();
    assert!(blob_record["elf_arch"].is_null(), "{blob_record}");
    assert_eq!(blob_record["passed"], false);

    // 空场景：拒绝且不创建输出目录
    let mut empty_scenario = args(&good_digest, "sim-empty", "fw.elf");
    empty_scenario["scenario"] = serde_json::json!("");
    let bad = call(TOOLS_BIN, "emb_simulate_record", empty_scenario, &root);
    assert_eq!(bad["ok"], serde_json::json!(false), "{bad}");
    assert!(!root.join("sim-empty").exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn board_test_record_checks_digest_and_serial_and_writes_receipt() {
    let (base, root) = fixture("board");
    let elf = elf_aarch64();
    std::fs::write(root.join("fw.elf"), &elf).unwrap();
    let good_digest = digest(&elf);
    let args = |declared: &str, out: &str, serial: &str| {
        serde_json::json!({
            "firmware_path": "fw.elf",
            "output_dir": out,
            "firmware_digest": declared,
            "board_serial": serial,
            "unit_passed": false,
            "integration_passed": true,
            "device_receipt": "receipt-1"
        })
    };
    let mismatch = call(
        TOOLS_BIN,
        "emb_board_test_record",
        args("sha256:deadbeef", "board-bad", "board-a1"),
        &root,
    );
    assert_eq!(mismatch["ok"], serde_json::json!(false), "{mismatch}");
    assert!(mismatch["error"]
        .as_str()
        .unwrap_or("")
        .starts_with("firmware-mismatch"));
    assert!(!root.join("board-bad").exists());

    // 板号字节集非法：拒绝且不创建输出目录
    for serial in ["board a1", "../board-a1", "board$"] {
        let bad = call(
            TOOLS_BIN,
            "emb_board_test_record",
            args(&good_digest, "board-serial", serial),
            &root,
        );
        assert_eq!(bad["ok"], serde_json::json!(false), "{bad}");
        assert!(!root.join("board-serial").exists());
    }

    let ok = call(
        TOOLS_BIN,
        "emb_board_test_record",
        args(&good_digest, "board-out", "board-a1"),
        &root,
    );
    assert_eq!(ok["ok"], serde_json::json!(true), "{ok}");
    assert_eq!(ok["image_digest"], good_digest);
    assert_eq!(ok["board_serial"], "board-a1");
    assert_eq!(ok["board_record"], "board-record.json");
    let record: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("board-out/board-record.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(record["image_digest"], good_digest);
    assert_eq!(record["board_serial"], "board-a1");
    assert_eq!(record["unit_passed"], false);
    assert_eq!(record["integration_passed"], true);
    assert_eq!(record["device_receipt"], "receipt-1");
    assert_eq!(record["size_bytes"], 64);

    // 空设备回执：拒绝且不创建输出目录
    let mut no_receipt = args(&good_digest, "board-no-receipt", "board-a1");
    no_receipt["device_receipt"] = serde_json::json!("");
    let bad = call(TOOLS_BIN, "emb_board_test_record", no_receipt, &root);
    assert_eq!(bad["ok"], serde_json::json!(false), "{bad}");
    assert!(!root.join("board-no-receipt").exists());
    let _ = std::fs::remove_dir_all(&base);
}
