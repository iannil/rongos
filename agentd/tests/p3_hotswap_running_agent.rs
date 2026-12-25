//! P3 热替换绑定在跑 Agent 的全链路测试（零 Mock）：
//! 真实 agentd + 真实 gateway (OpenAI provider 指向测试内的脚本 SSE 上游) + 进程内 factoryd
//! (LocalLibrongosClient + LocalToolExecutor，UDS + SO_PEERCRED) + 真实 agents/worker bundle。
//!
//! 它证明：
//! 1. 在跑的 Agent 跨过一次失败重载（非法清单）和一次成功重载（kb-v1 → kb-v2）后，
//!    仍用派发时绑定的插件（kb-v1）完成全部工具调用并正常退出；
//! 2. 新派发的 Agent 立即用新插件（kb-v2）；
//! 3. agentd 与 factoryd 都没有重启（在跑 Agent 的 pid 不变、状态仍是 Running）。
//!
//! 两个插件都是 mcp_http + 不可达 URL（127.0.0.1:1），宿主上不执行任何命令；
//! 工具调用因此必然以 tool_error 收场，审计里 allowed 仍为 true。

mod common;

use common::{boot_server, target_bin, write_bundle};
use factory_core::roles::RoleKind;
use factory_core::runtime::LocalLibrongosClient;
use factory_core::space::{Space, SpaceKind};
use factoryd::{cred::UdsCaller, FactoryRequest, FactoryResponse, FactoryService};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

/// v1 清单：mcp_http + 不可达 URL
const MANIFEST_V1: &str = r#"id = "kb-v1"
name = "kb-v1"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/v1"

[policy]
read_only = true
default_wall_ms = 2000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
"#;

/// v2 清单：只把 id 改成 kb-v2、version 改成 0.2.0、url 改成 http://127.0.0.1:1/v2
const MANIFEST_V2: &str = r#"id = "kb-v2"
name = "kb-v2"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.2.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/v2"

[policy]
read_only = true
default_wall_ms = 2000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
"#;

/// 非法清单：把 slot 写成 kbdocs（没有点），重载必须失败且不动当前注册表
const MANIFEST_INVALID: &str = r#"id = "kb-v1"
name = "kb-v1"
stage = "project_mgmt"
slot = "kbdocs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/v1"

[policy]
read_only = true
default_wall_ms = 2000

[[methods]]
name = "kb_search"
kind = "read"

[methods.args_schema]
type = "object"
required = ["query"]
additionalProperties = false

[methods.args_schema.properties.query]
type = "string"
"#;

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

/// 工具调用轮的 SSE 片段：tool_calls delta + finish_reason + usage + [DONE]
fn tool_call_sse(call_id: &str, query: &str) -> String {
    let args = serde_json::json!({
        "slot": "kb.docs",
        "method": "kb_search",
        "arguments": { "query": query },
    })
    .to_string();
    let chunk = serde_json::json!({
        "choices": [{
            "delta": {
                "tool_calls": [{
                    "index": 0,
                    "id": call_id,
                    "type": "function",
                    "function": { "name": "mcp_call", "arguments": args }
                }]
            }
        }]
    });
    format!(
        "data: {chunk}\n\ndata: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}],\"usage\":{{\"prompt_tokens\":20,\"completion_tokens\":10}}}}\n\ndata: [DONE]\n\n"
    )
}

/// 文本轮的 SSE 片段：content delta + finish_reason + usage + [DONE]
fn text_sse(text: &str) -> String {
    let chunk = serde_json::json!({ "choices": [{ "delta": { "content": text } }] });
    format!(
        "data: {chunk}\n\ndata: {{\"choices\":[{{\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":20,\"completion_tokens\":5}}}}\n\ndata: [DONE]\n\n"
    )
}

/// 逐行重读 audit.jsonl，取 kind == "tool_proxy" 的 record；解析不了的行直接跳过。
fn tool_audit_records(dir: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap_or_default();
    text.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["kind"] == "tool_proxy")
        .map(|v| v["record"].clone())
        .collect()
}

fn records_of(records: &[serde_json::Value], aid: abi::Aid) -> Vec<serde_json::Value> {
    records
        .iter()
        .filter(|r| r["aid"].as_u64() == Some(u64::from(aid)))
        .cloned()
        .collect()
}

fn agent_logs(aid: abi::Aid) -> String {
    librongos::logs(aid, 200).unwrap_or_default()
}

/// 等 Agent 退出；超时 panic 并打印日志，绝不挂住测试。
fn wait_agent(aid: abi::Aid, timeout: Duration) -> abi::ExitStatus {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(librongos::wait(aid));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(st)) => st,
        Ok(Err(e)) => panic!("等待 aid={aid} 退出失败: {e:?}"),
        Err(_) => panic!(
            "aid={aid} 在 {} 秒内没有退出\n日志:\n{}",
            timeout.as_secs(),
            agent_logs(aid)
        ),
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux musl worker artifacts and runtime Tool Proxy")]
fn p3_hot_swap_spares_the_running_agent_and_reaches_new_dispatches() {
    let dir = std::env::temp_dir().join(format!("rongos-p3-hotswap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let log_dir = dir.join("logs");
    let tools_dir = dir.join("tools.d");
    let ws_a = dir.join("ws-a");
    let ws_b = dir.join("ws-b");
    for d in [&log_dir, &tools_dir, &ws_a, &ws_b] {
        std::fs::create_dir_all(d).unwrap();
    }
    let manifest_path = tools_dir.join("stage1-kb.toml");
    std::fs::write(&manifest_path, MANIFEST_V1).unwrap();

    // 1. 脚本 SSE 上游：A 的第二次请求阻塞在闸门上，直到测试线程放行
    let (gate_tx, gate_rx) = mpsc::channel::<()>();
    let oai_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in oai_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (_hdrs, body) = read_http_req(&mut s);
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else { continue };

            // worker 必须经 UDS ToolProxy 发现并暴露 mcp_call 工具
            let has_mcp = v["tools"]
                .as_array()
                .map(|arr| arr.iter().any(|t| t["function"]["name"] == "mcp_call"))
                .unwrap_or(false);
            assert!(has_mcp, "worker 必须经 UDS ToolProxy 发现并暴露 mcp_call 工具: {v}");

            let tool_msgs = v["messages"]
                .as_array()
                .map(|msgs| msgs.iter().filter(|m| m["role"] == "tool").count())
                .unwrap_or(0);
            let is_a = serde_json::to_string(&v["messages"])
                .unwrap_or_default()
                .contains("AGENT-A");

            let sse = if is_a {
                match tool_msgs {
                    0 => tool_call_sse("call_a_1", "alpha"),
                    1 => {
                        if gate_rx.recv_timeout(Duration::from_secs(30)).is_err() {
                            // 闸门超时：让 worker 正常收尾，后面断言带着清晰原因失败
                            text_sse("A gate timeout.")
                        } else {
                            tool_call_sse("call_a_2", "beta")
                        }
                    }
                    _ => text_sse("A done."),
                }
            } else {
                match tool_msgs {
                    0 => tool_call_sse("call_b_1", "gamma"),
                    _ => text_sse("B done."),
                }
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
        api_key: Some("p3-test-key".into()),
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
    let worker_bundle = write_bundle(&dir, "p3-worker", &worker_bin);

    // 4. 进程内 factoryd（tools.d 里已经是 v1 清单）
    let mut fsvc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        tools_dir.clone(),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    fsvc.proc_dir = proc_dir.clone();
    fsvc.gateway_ledger_path = ledger_path.clone();
    fsvc.tool_proxy_sock = Some(factory_sock.to_string_lossy().into_owned());
    fsvc.worker_bundle_override = Some(worker_bundle);
    assert_eq!(
        fsvc.tools.get_slot("kb.docs").map(|p| p.id.as_str()),
        Some("kb-v1"),
        "初始注册表应是 v1"
    );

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

    // 5. 空间：dept-p3（只放行 kb.docs）→ proj-p3 → rel-p3
    {
        let mut g = shared_svc.lock().unwrap();
        for space in [
            Space {
                id: "dept-p3".into(),
                name: "P3 研发部".into(),
                parent_id: None,
                kind: SpaceKind::Department,
                quota: abi::Quota { tokens: 5000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec!["kb.docs".into()],
            },
            Space {
                id: "proj-p3".into(),
                name: "P3 项目".into(),
                parent_id: Some("dept-p3".into()),
                kind: SpaceKind::Project,
                quota: abi::Quota { tokens: 2000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            },
            Space {
                id: "rel-p3".into(),
                name: "P3 版本".into(),
                parent_id: Some("proj-p3".into()),
                kind: SpaceKind::Release,
                quota: abi::Quota { tokens: 1000, ..abi::Quota::unspecified() },
                shared_assets: vec![],
                allowed_slots: vec![],
            },
        ] {
            assert!(matches!(
                g.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(space)),
                FactoryResponse::Ok
            ));
        }
    }

    // 步骤 1：派发 A
    let aid_a = {
        let mut g = shared_svc.lock().unwrap();
        match g.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
            space_id: "rel-p3".into(),
            role: RoleKind::AiReq,
            workspace: ws_a.to_string_lossy().into_owned(),
            prompt: "AGENT-A: call the kb tool twice".into(),
            extra_quota: None,
            line: Some("main".into()),
        }) {
            FactoryResponse::Dispatched { aid, resolved_tools, .. } => {
                assert!(
                    resolved_tools.iter().any(|t| t == "kb.docs@kb-v1"),
                    "A 应解析到 kb.docs@kb-v1: {resolved_tools:?}"
                );
                aid
            }
            other => panic!("派发 A 失败: {other:?}"),
        }
    };

    // 步骤 2：等 A 的第一条 kb-v1 审计落盘，并记下 pid
    let pid_a = {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let records = tool_audit_records(&dir);
            if records
                .iter()
                .any(|r| r["aid"].as_u64() == Some(u64::from(aid_a)) && r["plugin_id"] == "kb-v1")
            {
                break;
            }
            if Instant::now() >= deadline {
                panic!(
                    "15 秒内没有等到 A 的第一条 kb-v1 审计\n审计: {records:?}\nA 日志:\n{}",
                    agent_logs(aid_a)
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        librongos::info(aid_a)
            .expect("A 应在 agentd 表内")
            .pid
            .expect("A 必须在跑，pid 不能为空")
    };

    // 步骤 3：非法清单重载必须失败，当前注册表不变
    std::fs::write(&manifest_path, MANIFEST_INVALID).unwrap();
    {
        let mut g = shared_svc.lock().unwrap();
        match g.handle_uds(UdsCaller::root(None), FactoryRequest::ToolReload) {
            FactoryResponse::Err { code, .. } => assert_eq!(code, abi::EINVAL, "非法清单必须被拒"),
            other => panic!("非法清单重载必须失败: {other:?}"),
        }
        assert_eq!(
            g.tools.get_slot("kb.docs").map(|p| p.id.as_str()),
            Some("kb-v1"),
            "失败的重载不得改动当前注册表"
        );
    }

    // 步骤 4：v2 清单重载成功；A 的进程与状态不受影响
    std::fs::write(&manifest_path, MANIFEST_V2).unwrap();
    {
        let mut g = shared_svc.lock().unwrap();
        assert!(matches!(
            g.handle_uds(UdsCaller::root(None), FactoryRequest::ToolReload),
            FactoryResponse::Ok
        ));
        assert_eq!(
            g.tools.get_slot("kb.docs").map(|p| p.id.as_str()),
            Some("kb-v2"),
            "成功的重载应把注册表换成 v2"
        );
    }
    let info_after = librongos::info(aid_a).expect("A 应仍在 agentd 表内");
    assert_eq!(info_after.pid, Some(pid_a), "agentd 不得重启，A 的 pid 必须不变");
    assert_eq!(info_after.state, abi::AgentState::Running, "A 必须仍在跑");

    // 步骤 5：放行 A 的第二次工具调用（它发生在换表之后）
    let _ = gate_tx.send(());

    // 步骤 6：A 正常跑完，两次工具调用都落到日志里
    let st_a = wait_agent(aid_a, Duration::from_secs(60));
    let logs_a = agent_logs(aid_a);
    assert_eq!(st_a.code, Some(0), "A 应正常退出，日志:\n{logs_a}");
    let call_lines: Vec<&str> = logs_a
        .lines()
        .filter(|l| l.contains("tool=mcp_call]"))
        .collect();
    assert_eq!(call_lines.len(), 2, "A 应有两次 mcp_call 工具调用，日志:\n{logs_a}");
    // worker 在每轮 LLM 调用之前自增 step，所以第 1、2 次工具调用分别记为 step=1、step=2
    assert!(
        logs_a.contains("[worker step=1 tool=mcp_call]"),
        "A 的第一次工具调用缺失，日志:\n{logs_a}"
    );
    assert!(
        logs_a.contains("[worker step=2 tool=mcp_call]"),
        "A 的第二次工具调用缺失，日志:\n{logs_a}"
    );

    // 步骤 7：A 的两条审计都指向派发时绑定的 kb-v1，没有任何 kb-v2
    let records = tool_audit_records(&dir);
    let a_records = records_of(&records, aid_a);
    assert_eq!(a_records.len(), 2, "A 应恰好两条工具审计: {a_records:?}");
    for r in &a_records {
        assert_eq!(r["plugin_id"], "kb-v1", "在跑的 A 必须继续用派发时绑定的插件: {r:?}");
        assert_eq!(r["allowed"], serde_json::json!(true), "{r:?}");
        assert_eq!(r["deny_reason"], "tool_error", "{r:?}");
    }
    assert!(
        records.iter().all(|r| r["plugin_id"] != "kb-v2"),
        "A 退出前不得出现任何 kb-v2 审计: {records:?}"
    );

    // 步骤 8：新派发的 B 立即用 kb-v2
    let aid_b = {
        let mut g = shared_svc.lock().unwrap();
        match g.handle_uds(UdsCaller::root(None), FactoryRequest::DispatchTask {
            space_id: "rel-p3".into(),
            role: RoleKind::AiReq,
            workspace: ws_b.to_string_lossy().into_owned(),
            prompt: "AGENT-B: call the kb tool once".into(),
            extra_quota: None,
            line: Some("main".into()),
        }) {
            FactoryResponse::Dispatched { aid, resolved_tools, .. } => {
                assert!(
                    resolved_tools.iter().any(|t| t == "kb.docs@kb-v2"),
                    "B 应解析到 kb.docs@kb-v2: {resolved_tools:?}"
                );
                aid
            }
            other => panic!("派发 B 失败: {other:?}"),
        }
    };
    let st_b = wait_agent(aid_b, Duration::from_secs(60));
    let logs_b = agent_logs(aid_b);
    assert_eq!(st_b.code, Some(0), "B 应正常退出，日志:\n{logs_b}");

    let records = tool_audit_records(&dir);
    let b_records = records_of(&records, aid_b);
    assert_eq!(b_records.len(), 1, "B 应恰好一条工具审计: {b_records:?}");
    assert_eq!(b_records[0]["plugin_id"], "kb-v2", "新派发必须用新插件: {:?}", b_records[0]);

    // 步骤 9：收尾
    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    std::env::remove_var("RONGOS_FACTORY_SOCK");
    std::env::remove_var("RONGOS_PROC_DIR");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
