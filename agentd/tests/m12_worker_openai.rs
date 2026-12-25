//! M12 端到端集成测试:真实 agentd + 真实 gateway (Provider::OpenAi + Bearer 鉴权) + 真实 agents/worker 二进制:
//! 1. 多步 ReAct 任务闭环:OpenAI SSE 流式 tool_calls(read_file → write_file → 最终回复)
//!    - 校验 HTTP Header 携带 Authorization: Bearer m12-test-key
//!    - 校验 gateway 自动将 rongos tool 定义与 tool_result 翻译为 OpenAI function/tool 协议
//!    - 校验受控工作区落盘 report.txt 内容精确一致 + 账本扣账准确(500 - 105 = 395)
//! 2. Token 预算硬熔断:低预算(25 tokens)在首轮透支后次轮被 gateway EAGAIN 拒绝,worker 退出码 3 → ExitReason::QuotaExceeded

mod common;

use common::{boot_server, write_bundle};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

fn worker_bin_path() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../target/aarch64-unknown-linux-musl/debug/worker")
    }
    #[cfg(target_arch = "x86_64")]
    {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/worker")
    }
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
            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse::<usize>().ok()).flatten()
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
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux musl worker artifact and runtime"
)]
fn m12_worker_openai_tool_loop_and_budget_stop() {
    let dir = std::env::temp_dir().join(format!("rongos-m12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_dir = dir.join("logs");
    let ws = dir.join("workspace");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::write(ws.join("input.txt"), "rongos-m12-data").unwrap();

    // 1. 启动本地 OpenAI 兼容 SSE 模拟远端(模拟 DeepSeek/Qwen/OpenRouter)
    let oai_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let oai_port = oai_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in oai_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let (hdrs, body) = read_http_req(&mut s);
            // 强校验 Bearer 鉴权头与 OpenAI tools 格式
            assert!(
                hdrs.to_ascii_lowercase().contains("authorization: bearer m12-test-key"),
                "OpenAI 主上游必须发送 Bearer 密钥:\n{hdrs}"
            );
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["stream"], serde_json::json!(true));
            assert_eq!(v["tools"][0]["type"], "function", "tools 必须自动适配为 OpenAI function 格式: {v}");
            let msgs = v["messages"].as_array().unwrap();
            let tool_msgs: Vec<&serde_json::Value> = msgs.iter().filter(|m| m["role"] == "tool").collect();

            let sse = match tool_msgs.len() {
                0 => {
                    // Turn 1: 调用 read_file(input.txt)
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_read\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"input.txt\\\"}\"}}]}}]}\n\n",
                        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":10}}\n\n",
                        "data: [DONE]\n\n"
                    )
                }
                1 => {
                    // Turn 2: 校验收到 input.txt 内容,调用 write_file(report.txt)
                    assert!(
                        tool_msgs[0]["content"].as_str().unwrap_or("").contains("rongos-m12-data"),
                        "Turn 2 应收到 read_file 结果: {:?}",
                        tool_msgs[0]
                    );
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_write\",\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"report.txt\\\",\\\"content\\\":\\\"SUMMARY: rongos-m12-data\\\"}\"}}]}}]}\n\n",
                        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":15}}\n\n",
                        "data: [DONE]\n\n"
                    )
                }
                _ => {
                    // Turn 3: 校验写入成功,流式返回最终文本
                    assert!(
                        tool_msgs[1]["content"].as_str().unwrap_or("").starts_with("ok:"),
                        "Turn 3 应收到 write_file 成功结果: {:?}",
                        tool_msgs[1]
                    );
                    concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"All \"}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"content\":\"done!\"}}]}\n\n",
                        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":25,\"completion_tokens\":5}}\n\n",
                        "data: [DONE]\n\n"
                    )
                }
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // 2. 启动 agentd 与 OpenAI 模式 gateway
    let sock = dir.join("agentd.sock");
    let gw_sock = dir.join("gateway.sock");
    let ledger_path = dir.join("gateway-ledger.json");
    let rt_path = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
    std::env::set_var("RONGOS_AGENT_LOG_DIR", &log_dir);
    std::env::set_var("RONGOS_RUNTIME_STATE", &rt_path);
    boot_server(&dir);

    let cfg = gateway::Config {
        provider: gateway::Provider::OpenAi,
        upstream_url: format!("http://127.0.0.1:{oai_port}/v1/chat/completions"),
        api_key: Some("m12-test-key".into()),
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
    let proc_dir_t = dir.join("agents");
    let ledger_t = ledger_path.clone();
    std::thread::spawn(move || {
        let _ = gateway::run(&gw_sock_t, &proc_dir_t, &ledger_t, cfg);
    });
    for _ in 0..50 {
        if gw_sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(gw_sock.exists(), "gateway.sock 未就绪");

    let wbin = worker_bin_path();
    assert!(std::path::Path::new(wbin).exists(), "worker debug 产物缺失: {wbin}");
    let bundle = write_bundle(&dir, "worker", wbin);

    // 3. 场景 1:3 步多工具任务完整闭环
    let aid1 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent: 0,
        quota: abi::Quota { tokens: 500, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec![
            "--workspace".into(),
            ws.to_string_lossy().into_owned(),
            "--".into(),
            "Read input.txt and write report.txt".into(),
        ],
        ..Default::default()
    })
    .unwrap();
    let st1 = librongos::wait(aid1).unwrap();
    let log1 = librongos::logs(aid1, 100).unwrap_or_default();
    assert_eq!(st1.code, Some(0), "worker 应成功退出, 日志:\n{log1}");
    assert_eq!(st1.reason, abi::ExitReason::Normal);
    assert_eq!(std::fs::read_to_string(ws.join("report.txt")).unwrap(), "SUMMARY: rongos-m12-data");
    assert!(log1.contains("All done!"), "日志应含流式最终回复:\n{log1}");
    assert!(log1.contains("[worker] done steps=3 tokens_in=75 tokens_out=30"), "日志:\n{log1}");

    let led = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(led.contains(r#""remaining":395"#), "500 - (30+45+30) = 395, 实际账本: {led}");

    // 4. 场景 2:极低预算(25 tokens) → Turn 1 透支(-5),Turn 2 被 EAGAIN 拒绝 → exit(3) QuotaExceeded
    let aid2 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle,
        parent: 0,
        quota: abi::Quota { tokens: 25, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec![
            "--workspace".into(),
            ws.to_string_lossy().into_owned(),
            "--".into(),
            "Low budget test".into(),
        ],
        ..Default::default()
    })
    .unwrap();
    let st2 = librongos::wait(aid2).unwrap();
    assert_eq!(st2.code, Some(abi::EXIT_QUOTA));
    assert_eq!(st2.reason, abi::ExitReason::QuotaExceeded);

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
