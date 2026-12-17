//! C1 回归：worker 视角经真实 factoryd UDS 调用 Tool Proxy。
//! 越权槽位、未声明方法、越界路径、非法参数必须被拒并落审计；合法方法仍成功。
//! macOS 上 getpeereid 取不到 pid，测试监听线程改用测试进程自身的 pid；Linux 上用真实 SO_PEERCRED。

use factory_core::roles::Stage;
use factory_toolbus::{
    MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolProxyRequest, ToolProxyResponse, ToolRoot,
    ToolTransport,
};
use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 工具二进制与测试二进制同在 debug 目录下，但测试二进制可能位于 `debug/deps/`，
/// 也可能更深（如 `debug/build/<pkg>/<hash>/out/`），所以逐级向上找到放有工具二进制的目录。
fn bin_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1) {
        if dir.join("rongos-mcp-tools").is_file() {
            return dir.to_path_buf();
        }
    }
    panic!("找不到 rongos-mcp-tools，先运行 cargo build -p factory-toolbus（自 {} 向上查找）", exe.display());
}

fn method(name: &str, kind: MethodKind, path_args: &[&str], args_schema: serde_json::Value) -> ToolMethod {
    ToolMethod {
        name: name.into(),
        kind,
        path_args: path_args.iter().map(|s| s.to_string()).collect(),
        url_args: vec![],
        url_allowlist: vec![],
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
            command: bin_dir().join("rongos-mcp-tools").to_string_lossy().into_owned(),
            args: vec![],
            env: BTreeMap::new(),
            root,
        },
        policy: ToolPolicy { default_wall_ms: 15_000, ..ToolPolicy::default() },
        methods,
    }
}

fn invoke(
    sock: &Path,
    aid: abi::Aid,
    slot: &str,
    method: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, u16> {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(
        &mut s,
        &FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
            aid,
            slot: slot.into(),
            method: method.into(),
            arguments,
        }),
    )
    .unwrap();
    match abi::read_msg::<FactoryResponse>(&mut s).unwrap() {
        FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => Ok(output),
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, .. }) => Err(code),
        // Linux 上 aid 没有 /proc 映射时由 SO_PEERCRED 防伪拦下
        FactoryResponse::Err { code, .. } => Err(code),
        other => panic!("意外响应: {other:?}"),
    }
}

#[test]
fn c1_capability_model_blocks_escape_and_keeps_safe_tools_working() {
    let tools_bin = bin_dir().join("rongos-mcp-tools");
    assert!(tools_bin.is_file(), "缺少工具二进制，先运行 cargo build -p factory-toolbus: {}", tools_bin.display());

    let dir = std::env::temp_dir().join(format!("rongos-c1-regress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws_a = dir.join("ws-a");
    let ws_b = dir.join("ws-b");
    let kb = dir.join("kb");
    let proc_dir = dir.join("proc");
    for d in [&ws_a, &ws_b, &kb, &proc_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let (ws_a, ws_b, kb) = (
        ws_a.canonicalize().unwrap(),
        ws_b.canonicalize().unwrap(),
        kb.canonicalize().unwrap(),
    );

    // Linux 上 SO_PEERCRED 取到的是本测试进程的 pid，映射到 aid 1 / 2
    let my_pid = std::process::id();
    std::fs::write(proc_dir.join("1"), format!("aid=1\nparent=0\npid={my_pid}\n")).unwrap();
    std::fs::write(proc_dir.join("2"), format!("aid=2\nparent=0\npid={my_pid}\n")).unwrap();

    // 工件
    std::fs::write(kb.join("guide.md"), "# 规范\n所有业务 Agent 必须零外网。\n").unwrap();
    std::fs::write(
        ws_a.join("arch_good.md"),
        "# 4A 架构\n## 边界\n微内核边界。\n## 接口\n```mermaid\nflowchart LR\nA-->B\n```\n",
    )
    .unwrap();
    std::fs::write(ws_a.join("leak.env"), "API_KEY=sk-WS-A-ONLY\n").unwrap();
    std::fs::write(ws_b.join("arch_b.md"), "# B 的架构\n边界 接口\n").unwrap();
    std::fs::write(ws_b.join("leak_b.env"), "API_KEY=sk-WS-B-ONLY\n").unwrap();
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    std::fs::write(ws_a.join("payload.elf"), &elf).unwrap();

    let mut svc = FactoryService::new(
        factory_core::runtime::LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    svc.proc_dir = proc_dir;

    let str_schema = |name: &str| {
        serde_json::json!({
            "type": "object", "required": [name], "additionalProperties": false,
            "properties": { name: { "type": "string" } }
        })
    };
    for plugin in [
        stdio_plugin(
            "rongos-kb-docs",
            "kb.docs",
            ToolRoot::Fixed(kb.to_string_lossy().into_owned()),
            vec![method("kb_search", MethodKind::Read, &[], str_schema("query"))],
        ),
        stdio_plugin(
            "rongos-arch-validate",
            "arch.model",
            ToolRoot::Workspace,
            vec![method("arch_validate", MethodKind::Read, &["path"], str_schema("path"))],
        ),
        stdio_plugin(
            "rongos-sec-scan",
            "sec.scan",
            ToolRoot::Workspace,
            vec![method(
                "secret_scan",
                MethodKind::Read,
                &[],
                serde_json::json!({ "type": "object", "additionalProperties": false }),
            )],
        ),
        stdio_plugin(
            "emb-firmware-packager",
            "emb.sim",
            ToolRoot::Workspace,
            vec![method(
                "emb_package_firmware",
                MethodKind::Write,
                &["binary_path", "output_dir"],
                serde_json::json!({
                    "type": "object", "required": ["binary_path", "output_dir"], "additionalProperties": false,
                    "properties": { "binary_path": { "type": "string" }, "output_dir": { "type": "string" } }
                }),
            )],
        ),
    ] {
        assert!(matches!(
            svc.handle_uds(UdsCaller::root(None), FactoryRequest::ToolRegister(plugin)),
            FactoryResponse::Ok
        ));
    }
    svc.proxy.grant(
        1,
        ["kb.docs".to_string(), "arch.model".to_string(), "sec.scan".to_string(), "emb.sim".to_string()],
        ws_a.clone(),
    );
    svc.proxy.grant(2, ["arch.model".to_string(), "sec.scan".to_string()], ws_b.clone());

    // 真实 factoryd UDS 服务
    let sock = dir.join("factoryd.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let shared = Arc::new(Mutex::new(svc));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = shared.clone();
            std::thread::spawn(move || {
                let caller = match factoryd::cred::peer_caller(&s) {
                    Some(c) if c.pid.is_some() => c,
                    _ => UdsCaller::root(Some(std::process::id())),
                };
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });

    // —— 拒绝 ——
    // 1. 宿主侧没有 run_tests
    assert_eq!(
        invoke(&sock, 1, "kb.docs", "run_tests", serde_json::json!({ "command": "id -un; cat /etc/hosts" })),
        Err(abi::EPERM)
    );
    // 2. 未声明方法
    assert_eq!(invoke(&sock, 1, "arch.model", "git_status", serde_json::json!({})), Err(abi::EPERM));
    // 3. 越界路径：root 外绝对路径、..、另一个 Agent 的 workspace
    assert_eq!(
        invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "/etc/hosts" })),
        Err(abi::EPERM)
    );
    assert_eq!(
        invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "../ws-b/arch_b.md" })),
        Err(abi::EPERM)
    );
    assert_eq!(
        invoke(
            &sock,
            1,
            "arch.model",
            "arch_validate",
            serde_json::json!({ "path": ws_b.join("arch_b.md").to_string_lossy() })
        ),
        Err(abi::EPERM)
    );
    // 4. 固件打包的输出目录越界
    assert_eq!(
        invoke(
            &sock,
            1,
            "emb.sim",
            "emb_package_firmware",
            serde_json::json!({ "binary_path": "payload.elf", "output_dir": "../ws-b/pwn" })
        ),
        Err(abi::EPERM)
    );
    assert!(!ws_b.join("pwn").exists());
    // 5. 参数不合 schema
    assert_eq!(
        invoke(&sock, 1, "kb.docs", "kb_search", serde_json::json!({ "query": "零外网", "cmd": "id" })),
        Err(abi::EINVAL)
    );
    // 6. 未授权槽位
    assert_eq!(invoke(&sock, 2, "kb.docs", "kb_search", serde_json::json!({ "query": "x" })), Err(abi::EPERM));
    // 7. 未授权 aid
    assert_eq!(invoke(&sock, 3, "kb.docs", "kb_search", serde_json::json!({ "query": "x" })), Err(abi::EPERM));

    // —— 放行 ——
    let k = invoke(&sock, 1, "kb.docs", "kb_search", serde_json::json!({ "query": "零外网" })).expect("kb_search");
    assert!(k["count"].as_u64().unwrap_or(0) >= 1, "{k}");
    let a = invoke(&sock, 1, "arch.model", "arch_validate", serde_json::json!({ "path": "arch_good.md" })).expect("arch_validate");
    assert_eq!(a["passed"], serde_json::json!(true), "{a}");
    let s = invoke(&sock, 1, "sec.scan", "secret_scan", serde_json::json!({})).expect("secret_scan");
    assert_eq!(s["clean"], serde_json::json!(false), "{s}");
    assert!(serde_json::to_string(&s).unwrap().contains("leak.env"));
    assert!(!serde_json::to_string(&s).unwrap().contains("leak_b.env"), "aid=1 不得看到 ws-b");
    let s_b = invoke(&sock, 2, "sec.scan", "secret_scan", serde_json::json!({})).expect("secret_scan b");
    assert!(serde_json::to_string(&s_b).unwrap().contains("leak_b.env"));
    assert!(!serde_json::to_string(&s_b).unwrap().contains("leak.env"), "aid=2 不得看到 ws-a");
    let f = invoke(
        &sock,
        1,
        "emb.sim",
        "emb_package_firmware",
        serde_json::json!({ "binary_path": "payload.elf", "output_dir": "fw" }),
    )
    .expect("emb_package_firmware");
    assert_eq!(f["ok"], serde_json::json!(true), "{f}");
    assert!(ws_a.join("fw/SHA256SUMS").is_file());

    // —— 审计 ——
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    for reason in [
        "undeclared_method",
        "path_escape",
        "schema",
        "ungranted",
    ] {
        assert!(audit.contains(&format!("\"deny_reason\":\"{reason}\"")), "缺少 {reason}:\n{audit}");
    }
    let digest = factory_toolbus::sha256::sha256_hex(
        serde_json::to_string(&serde_json::json!({ "command": "id -un; cat /etc/hosts" }))
            .unwrap()
            .as_bytes(),
    );
    assert!(audit.contains(&digest), "审计必须记录参数摘要");
    assert!(!audit.contains("id -un; cat /etc/hosts"), "审计不得记录参数原文");
    assert!(!audit.contains("/etc/hosts"), "审计不得记录越界路径原文");
    assert!(!audit.contains("arch_b.md"), "审计不得记录越界路径原文");
    assert!(!audit.contains("sk-WS-A-ONLY"), "审计不得记录密钥原文");

    let _ = std::fs::remove_dir_all(&dir);
}
