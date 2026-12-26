//! P2 全真端到端集成测试（零 Mock）：
//! 真实 agentd + 真实 gateway (WAL 账本) + 真实 factoryd UDS (LocalLibrongosClient + LocalToolExecutor + SO_PEERCRED)
//! + 真实 agents/worker 二进制 + 真实 mcp-fs-git MCP stdio Server 二进制：
//! 1. factoryd 创建空间并注册真实 mcp-fs-git 工具插件（slot = scm.git）
//! 2. factoryd 经真实 librongos::spawn 拉起 worker（带 --role ai-code --tool-proxy <factoryd.sock>）
//! 3. worker 经 UDS 连接 factoryd（真实 SO_PEERCRED PID->AID 鉴权），发现授权槽位 scm.git，注入 mcp_call 工具
//! 4. LLM 触发 mcp_call(slot="scm.git", method="repo_search", pattern="RONGOS_P2_MAGIC")
//!    -> factoryd 真实拉起 mcp-fs-git 完成 initialize + notifications/initialized + tools/call 握手
//!    -> 返回真实命中文件 magic.rs -> worker 写入 workspace/mcp_verified.txt 并正常退出
//! 5. 断言：workspace/mcp_verified.txt 含真实 MCP 返回、gateway 账本按 rongos.space=rel-p2 精准记账、audit.jsonl 落盘

mod common;

use common::{boot_server, write_bundle};
use factory_core::roles::{RoleKind, Stage};
use factory_core::runtime::LocalLibrongosClient;
use factory_core::space::{Space, SpaceKind};
use factory_toolbus::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolRoot, ToolTransport};
use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn target_bin(name: &str) -> String {
    #[cfg(target_arch = "aarch64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug/");
    #[cfg(target_arch = "x86_64")]
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/");
    format!("{dir}{name}")
}

fn read_http_req(s: &mut std::net::TcpStream) -> (String, String) {
    let mut buf = [0u8; 4096];
    let mut got = Vec::new();
    let mut hdr_end = None;
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                got.extend_from_slice(&buf[..n]);
                if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                    hdr_end = Some(pos + 4);
                    break;
                }
            }
        }
    }
    let Some(end) = hdr_end else {
        return (String::new(), String::new());
    };
    let hdrs = String::from_utf8_lossy(&got[..end]).into_owned();
    let cl = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while got.len() < end + cl {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let body = String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned();
    (hdrs, body)
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux musl worker artifacts and SO_PEERCRED runtime")]
fn p2_real_agentd_gateway_factoryd_worker_mcp_e2e() {
    let dir = std::env::temp_dir().join(format!("rongos-p2-real-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let log_dir = dir.join("logs");
    let ws = dir.join("workspace");
    let repo_dir = dir.join("repo");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join("magic.rs"), "pub const MARKER: &str = \"RONGOS_P2_MAGIC\";\n").unwrap();

    // 1. 启动本地 OpenAI 兼容 SSE 测试服务端（驱动真实 worker 执行 mcp_call -> write_file -> done）
    let oai_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in oai_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (_hdrs, body) = read_http_req(&mut s);
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let msgs = v["messages"].as_array().unwrap();
            let tool_msgs: Vec<&serde_json::Value> =
                msgs.iter().filter(|m| m["role"] == "tool").collect();

            // 校验 worker 已自动通过 ToolProxy 发现并向 LLM 暴露了 mcp_call 工具
            let has_mcp = v["tools"]
                .as_array()
                .map(|arr| arr.iter().any(|t| t["function"]["name"] == "mcp_call"))
                .unwrap_or(false);
            assert!(has_mcp, "worker 必须经 UDS ToolProxy 发现并暴露 mcp_call 工具: {v}");

            let sse = match tool_msgs.len() {
                0 => concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_mcp_1\",\"type\":\"function\",\"function\":{\"name\":\"mcp_call\",\"arguments\":\"{\\\"slot\\\":\\\"scm.git\\\",\\\"method\\\":\\\"repo_search\\\",\\\"arguments\\\":{\\\"pattern\\\":\\\"RONGOS_P2_MAGIC\\\"}}\"}}]}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":10}}\n\n",
                    "data: [DONE]\n\n"
                )
                .to_string(),
                1 => {
                    let mcp_out = tool_msgs[0]["content"].as_str().unwrap_or("");
                    assert!(
                        mcp_out.contains("magic.rs"),
                        "真实 mcp-fs-git 应返回命中文件 magic.rs，实际: {mcp_out}"
                    );
                    let arg_json = serde_json::json!({
                        "path": "mcp_verified.txt",
                        "content": mcp_out,
                    })
                    .to_string();
                    let chunk = serde_json::json!({
                        "choices": [{
                            "delta": {
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "call_wr_2",
                                    "type": "function",
                                    "function": { "name": "write_file", "arguments": arg_json }
                                }]
                            }
                        }]
                    });
                    format!(
                        "data: {chunk}\n\ndata: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}],\"usage\":{{\"prompt_tokens\":35,\"completion_tokens\":15}}}}\n\ndata: [DONE]\n\n"
                    )
                }
                _ => concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"P2 MCP verified.\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":5}}\n\n",
                    "data: [DONE]\n\n"
                )
                .to_string(),
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // 2. 启动真实 agentd + 真实 gateway
    let sock = dir.join("agentd.sock");
    let gw_sock = dir.join("gateway.sock");
    let factory_sock = dir.join("factoryd.sock");
    let ledger_path = dir.join("ledger.json");
    let proc_dir = dir.join("agents");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
    std::env::set_var("RONGOS_FACTORY_SOCK", &factory_sock);
    std::env::set_var("RONGOS_PROC_DIR", &proc_dir);
    std::env::set_var("RONGOS_AGENT_LOG_DIR", &log_dir);
    std::env::set_var("RONGOS_RUNTIME_STATE", dir.join("agentd-runtime.json"));

    let gw_cfg = gateway::Config {
        provider: gateway::Provider::OpenAi,
        upstream_url: format!("http://127.0.0.1:{oai_port}/v1/chat/completions"),
        api_key: Some("p2-test-key".into()),
        model: "deepseek-chat".into(),
        probe: false,
        local_url: None,
        local_model: None,
        route: gateway::route::Route::RemoteOnly,
        remote_configured: true,
        embedding_url: None,
        embedding_model: None,
        model_aliased: false,
    };
    let gw_sock_t = gw_sock.clone();
    let proc_dir_t = proc_dir.clone();
    let ledger_t = ledger_path.clone();
    std::thread::spawn(move || {
        let _ = gateway::run(&gw_sock_t, &proc_dir_t, &ledger_t, gw_cfg);
    });
    for _ in 0..50 {
        if gw_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    boot_server(&dir);

    // 3. 打包真实 worker bundle
    let worker_bin = target_bin("worker");
    assert!(std::path::Path::new(&worker_bin).exists(), "缺少 worker 二进制: {worker_bin}");
    let mcp_bin = target_bin("mcp-fs-git");
    assert!(std::path::Path::new(&mcp_bin).exists(), "缺少 mcp-fs-git 二进制: {mcp_bin}");
    let worker_bundle = write_bundle(&dir, "p2-worker", &worker_bin);

    // 4. 启动真实 factoryd UDS 服务（LocalLibrongosClient + LocalToolExecutor + SO_PEERCRED）
    let mut fsvc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    fsvc.proc_dir = proc_dir.clone();
    fsvc.gateway_ledger_path = ledger_path.clone();
    fsvc.tool_proxy_sock = Some(factory_sock.to_string_lossy().into_owned());
    fsvc.worker_bundle_override = Some(worker_bundle);

    let shared_svc = Arc::new(Mutex::new(fsvc));
    let flistener = UnixListener::bind(&factory_sock).unwrap();
    let shared_srv = shared_svc.clone();
    std::thread::spawn(move || {
        for stream in flistener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = shared_srv.clone();
            std::thread::spawn(move || {
                let Some(caller) = factoryd::cred::peer_caller(&s) else { return };
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });

    // 5. 经真实 factoryd 创建空间 + 注册真实 mcp-fs-git 工具 + 派发真实 AiCode 任务
    {
        let mut g = shared_svc.lock().unwrap();
        assert!(matches!(
            g.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "dept-p2".into(),
                name: "P2 研发部".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: abi::Quota { tokens: 5000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec!["scm.git".into()],
            })),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            g.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "proj-p2".into(),
                name: "P2 项目".into(),
                parent_id: Some("dept-p2".into()),
                kind: SpaceKind::Project,
                quota: abi::Quota { tokens: 2000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            g.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(Space {
                id: "rel-p2".into(),
                name: "P2 版本".into(),
                parent_id: Some("proj-p2".into()),
                kind: SpaceKind::Release,
                quota: abi::Quota { tokens: 1000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            })),
            FactoryResponse::Ok
        ));
        assert!(matches!(
            g.handle_uds(UdsCaller::root(None), FactoryRequest::ToolRegister(ToolPlugin {
                id: "scm-git-real".into(),
                name: "Real MCP FS/Git".into(),
                stage: Stage::DevBuild,
                slot: "scm.git".into(),
                version: "0.1.0".into(),
                transport: ToolTransport::McpStdio {
                    command: mcp_bin,
                    args: vec![],
                    env: BTreeMap::new(),
                    root: ToolRoot::Fixed(repo_dir.to_string_lossy().into_owned()),
                },
                policy: ToolPolicy { read_only: true, default_wall_ms: 15_000, ..ToolPolicy::default() },
                methods: vec![ToolMethod {
                    name: "repo_search".into(),
                    kind: MethodKind::Read,
                    path_args: vec![],
                    url_args: vec![],
                    url_allowlist: vec![],
                    args_schema: serde_json::json!({
                        "type": "object",
                        "required": ["pattern"],
                        "additionalProperties": false,
                        "properties": { "pattern": { "type": "string" } }
                    }),
                }],
            })),
            FactoryResponse::Ok
        ));
    }

    let aid = {
        let mut g = shared_svc.lock().unwrap();
        match g.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
            space_id: "rel-p2".into(),
            role: RoleKind::AiCode,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "Search RONGOS_P2_MAGIC via MCP and save to mcp_verified.txt".into(),
            extra_quota: None,
            line: Some("main".into()),
        }) {
            FactoryResponse::Dispatched { aid, .. } => aid,
            other => panic!("派发失败: {other:?}"),
        }
    };

    // 6. 等待真实 worker 完成并校验全部端到端证据
    let st = librongos::wait(aid).unwrap();
    let logs = librongos::logs(aid, 200).unwrap_or_default();
    assert_eq!(st.code, Some(0), "真实 worker 应正常退出，日志:\n{logs}");

    let verified = std::fs::read_to_string(ws.join("mcp_verified.txt")).unwrap();
    assert!(verified.contains("magic.rs"), "mcp_verified.txt 应含真实 MCP 输出: {verified}");

    // 校验 gateway 账本精准按 rongos.space=rel-p2 归集真实 Token（20+10 + 35+15 + 20+5 = 105）
    let snap = shared_svc.lock().unwrap().efficiency_snapshot();
    // This legacy, single-identity gateway has no managed live projection.
    // Verify the actual durable charges independently, never feed them to admission.
    assert_eq!(snap.usage.status, factory_core::budget::UsageStatus::Unavailable);
    assert!(snap.tokens_by_space.is_empty());
    let charges = gateway::ledger::load(&ledger_path).space_tokens;
    assert_eq!(
        charges.get("rel-p2").copied(),
        Some(105),
        "gateway 应按 rel-p2 精准归集 105 tokens: {:?}",
        charges
    );

    // 校验落盘 audit.jsonl 记录了真实 MCP tool_proxy 调用
    let audit_text = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit_text.contains("tool_proxy"), "audit.jsonl 应记录 tool_proxy:\n{audit_text}");
    assert!(audit_text.contains("scm-git-real"), "audit.jsonl 应记录插件 ID:\n{audit_text}");

    // 校验外部冒充 aid 调用 ToolProxy 被真实 SO_PEERCRED 拦截（本测试进程 pid != worker pid）
    let mut s = std::os::unix::net::UnixStream::connect(&factory_sock).unwrap();
    abi::write_msg(
        &mut s,
        &FactoryRequest::ToolProxy(factory_toolbus::ToolProxyRequest::ListTools { aid }),
    )
    .unwrap();
    let spoof_resp: FactoryResponse = abi::read_msg(&mut s).unwrap();
    assert!(
        matches!(spoof_resp, FactoryResponse::Err { code, .. } if code == abi::EPERM),
        "冒充 aid 必须被真实 SO_PEERCRED 返回 EPERM: {spoof_resp:?}"
    );

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    std::env::remove_var("RONGOS_FACTORY_SOCK");
    std::env::remove_var("RONGOS_PROC_DIR");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
