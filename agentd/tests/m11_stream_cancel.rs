//! M11 端到端集成测试:真实 gateway UDS + 真实 TCP SSE 上游 + librongos 流式/取消全链路:
//! 1. Anthropic SSE 多块文本 + tool_use 透传 + 账本扣账
//! 2. 在途流式调用被另一线程经 librongos::llm_cancel(request_id) 显式取消并释放多余预扣
//! 3. 客户端回调返回 false 立即断连取消并释放预扣
//! 4. 远端 503(零 chunk 发送前)无缝回落本地 OpenAI SSE 上游
//! 5. Prometheus /metrics 准确记录 llm_stream_calls_total / llm_cancelled_total / fallback_local_total

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::sync::mpsc;
use std::time::Duration;

fn read_http_body(s: &mut std::net::TcpStream) -> String {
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
    let Some(end) = hdr_end else { return String::new() };
    let hdrs = String::from_utf8_lossy(&got[..end]);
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
    String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned()
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux SO_PEERCRED PID-to-AID semantics"
)]
fn m11_streaming_sse_cancel_and_local_fallback() {
    let dir = std::env::temp_dir().join(format!("rongos-m11-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let proc_dir = dir.join("agents");
    std::fs::create_dir_all(&proc_dir).unwrap();
    let gw_sock = dir.join("gateway.sock");
    let ledger_path = dir.join("ledger.json");

    // 1. 启动真实本地 TCP Anthropic SSE 模拟上游
    let remote_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_port = remote_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in remote_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            std::thread::spawn(move || {
                let body = read_http_body(&mut s);
                let v: serde_json::Value = serde_json::from_str(&body).unwrap_or_default();
                let model = v["model"].as_str().unwrap_or("");
                match model {
                    "m11-normal" => {
                        assert_eq!(v["stream"], serde_json::json!(true));
                        let sse = concat!(
                            "event: message_start\n",
                            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":30}}}\n\n",
                            "event: content_block_delta\n",
                            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hel\"}}\n\n",
                            "event: content_block_delta\n",
                            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
                            "event: content_block_start\n",
                            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_m11\",\"name\":\"get_weather\"}}\n\n",
                            "event: content_block_delta\n",
                            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Tokyo\\\"}\"}}\n\n",
                            "event: content_block_stop\n",
                            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
                            "event: message_delta\n",
                            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10}}\n\n",
                            "event: message_stop\n",
                            "data: {\"type\":\"message_stop\"}\n\n",
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                            sse.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    "m11-slow-cancel" | "m11-cb-cancel" => {
                        let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                        if s.write_all(hdr.as_bytes()).is_err() {
                            return;
                        }
                        let start = "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":5}}}\n\n";
                        let first = "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"first\"}}\n\n";
                        if s.write_all(start.as_bytes()).is_err() || s.write_all(first.as_bytes()).is_err() {
                            return;
                        }
                        let _ = s.flush();
                        for i in 0..40 {
                            std::thread::sleep(Duration::from_millis(25));
                            let ev = format!(
                                "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"-{i}\"}}}}\n\n"
                            );
                            if s.write_all(ev.as_bytes()).is_err() || s.flush().is_err() {
                                break;
                            }
                        }
                    }
                    "m11-fallback" => {
                        let resp = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
                        let _ = s.write_all(resp.as_bytes());
                    }
                    _ => {
                        let resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad";
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
            });
        }
    });

    // 2. 启动本地 OpenAI SSE 模拟上游(用于回落验证)
    let local_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_port = local_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in local_listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let _ = read_http_body(&mut s);
            let sse = concat!(
                "data: {\"choices\":[{\"delta\":{\"content\":\"loc\"}}]}\n\n",
                "data: {\"choices\":[{\"delta\":{\"content\":\"al\"}}],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":4}}\n\n",
                "data: [DONE]\n\n",
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",
                sse.len()
            );
            let _ = s.write_all(resp.as_bytes());
        }
    });

    // 3. 挑空闲端口启 gateway metrics 并运行真实 gateway
    let metrics_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let metrics_addr = format!("127.0.0.1:{metrics_port}");
    std::env::set_var("RONGOS_GATEWAY_METRICS_ADDR", &metrics_addr);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);

    let cfg = gateway::Config {
        provider: gateway::Provider::Anthropic,
        upstream_url: format!("http://127.0.0.1:{remote_port}/v1/messages"),
        api_key: None,
        model: "m11-normal".into(),
        probe: false,
        local_url: Some(format!("http://127.0.0.1:{local_port}/v1/chat/completions")),
        local_model: None,
        route: gateway::route::Route::RemoteFirst,
        remote_configured: true,
        embedding_url: None,
        embedding_model: None,
        model_aliased: false,
    };
    let gw_sock_t = gw_sock.clone();
    let proc_dir_t = proc_dir.clone();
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

    // 4. 先以非托管调用方注册 aid=1(200 token 预算),再将本进程 PID 写入 proc_dir/1 供 SO_PEERCRED 校验
    {
        let mut s = UnixStream::connect(&gw_sock).unwrap();
        abi::write_msg(&mut s, &abi::GatewayRequest::Register { aid: 1, parent: 0, declared: 200, labels: Default::default() }).unwrap();
        let resp: abi::GatewayResponse = abi::read_msg(&mut s).unwrap();
        assert!(matches!(resp, abi::GatewayResponse::Ok));
    }
    std::fs::write(
        proc_dir.join("1"),
        format!("aid=1\nparent=0\nname=m11\nstate=Running\npid={}\n", std::process::id()),
    )
    .unwrap();
    std::env::set_var(abi::ENV_AID, "1");

    // 场景 1:正常流式 + tool_calls + 扣账(200 - 40 = 160)
    let mut chunks = Vec::new();
    let out = librongos::llm_chat_stream(
        "sys",
        vec![abi::LlmMessage { role: "user".into(), content: serde_json::json!("weather?") }],
        vec![serde_json::json!({"name": "get_weather"})],
        Some("m11-normal".into()),
        64,
        |ch| {
            chunks.push(ch.clone());
            true
        },
    )
    .unwrap();
    assert_eq!(out.text, "hello");
    assert_eq!((out.input_tokens, out.output_tokens), (30, 10));
    assert_eq!(out.tool_calls.len(), 1);
    assert_eq!(out.tool_calls[0]["name"], "get_weather");
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].text_delta, "hel");
    assert_eq!(chunks[1].text_delta, "lo");
    assert_eq!(chunks[2].tool_calls_delta.len(), 1);

    // 场景 2:外部线程经 librongos::llm_cancel(req_id) 取消在途流
    let req_id = librongos::next_request_id();
    let (tx, rx) = mpsc::channel::<()>();
    let cancel_thread = std::thread::spawn(move || {
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        librongos::llm_cancel(req_id).unwrap();
    });
    let mut got_first = false;
    let err = librongos::llm_chat_stream_with_id(
        req_id,
        "sys",
        vec![abi::LlmMessage { role: "user".into(), content: serde_json::json!("slow") }],
        vec![],
        Some("m11-slow-cancel".into()),
        100,
        |ch| {
            if !got_first && ch.text_delta == "first" {
                got_first = true;
                let _ = tx.send(());
            }
            true
        },
    );
    cancel_thread.join().unwrap();
    assert!(got_first, "取消前应已收到首个增量 chunk");
    assert_eq!(err, Err(librongos::LlmError::Cancelled));

    // 场景 3:客户端回调返回 false 立即中止取消
    let mut seen_cb = 0usize;
    let err2 = librongos::llm_chat_stream(
        "sys",
        vec![abi::LlmMessage { role: "user".into(), content: serde_json::json!("cb") }],
        vec![],
        Some("m11-cb-cancel".into()),
        100,
        |_| {
            seen_cb += 1;
            false
        },
    );
    assert_eq!(seen_cb, 1);
    assert_eq!(err2, Err(librongos::LlmError::Cancelled));

    // 等服务端异步断连处理完成释放预扣(短等 100ms),再发起场景 4 验证无预扣泄漏且本地回落正常
    std::thread::sleep(Duration::from_millis(100));

    // 场景 4:远端 503(未发 chunk)无缝回落本地 OpenAI SSE 流
    let mut fb_parts = Vec::new();
    let fb_out = librongos::llm_chat_stream(
        "sys",
        vec![abi::LlmMessage { role: "user".into(), content: serde_json::json!("fallback") }],
        vec![],
        Some("m11-fallback".into()),
        64,
        |ch| {
            fb_parts.push(ch.text_delta.clone());
            true
        },
    )
    .unwrap();
    assert_eq!(fb_parts, vec!["loc", "al"]);
    assert_eq!(fb_out.text, "local");
    assert_eq!((fb_out.input_tokens, fb_out.output_tokens), (8, 4));

    // 场景 5:核对 Prometheus /metrics
    let mut ms = std::net::TcpStream::connect(&metrics_addr).unwrap();
    ms.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let mut metrics = String::new();
    let _ = ms.read_to_string(&mut metrics);
    assert!(metrics.contains("rongos_gateway_llm_stream_calls_total 2"), "metrics:\n{metrics}");
    assert!(metrics.contains("rongos_gateway_llm_cancelled_total 2"), "metrics:\n{metrics}");
    assert!(metrics.contains("rongos_gateway_fallback_local_total 1"), "metrics:\n{metrics}");

    std::env::remove_var(abi::ENV_AID);
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_METRICS_ADDR");
    let _ = std::fs::remove_dir_all(&dir);
}
