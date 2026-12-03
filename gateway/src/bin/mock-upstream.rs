//! mock Anthropic Messages 上游(spec M3b §3.2 + M11 SSE 流式支持):
//! 固定响应+固定 usage,make test 确定性判据的上游。
//! env 可调:MOCK_TEXT/MOCK_INPUT/MOCK_OUTPUT(缺省 mock-reply/100/20)。
//! 当请求体包含 `"stream":true` 时返回标准 Anthropic SSE 事件流。
use std::io::{Read, Write};

fn parse_content_length(headers: &str) -> usize {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    0
}

fn main() {
    let text = std::env::var("MOCK_TEXT").unwrap_or_else(|_| "mock-reply".into());
    let inp: u64 = std::env::var("MOCK_INPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    let outp: u64 = std::env::var("MOCK_OUTPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let l = std::net::TcpListener::bind("127.0.0.1:8300").expect("mock bind 8300");
    loop {
        let Ok((mut s, _)) = l.accept() else { continue };
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        let mut hdr_end = None;
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if let Some(pos) = got.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end = Some(pos + 4);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let body_str = if let Some(end) = hdr_end {
            let hdrs = String::from_utf8_lossy(&got[..end]);
            let cl = parse_content_length(&hdrs).min(64 * 1024);
            while got.len() < end + cl {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            String::from_utf8_lossy(&got[end..(end + cl).min(got.len())]).into_owned()
        } else {
            String::new()
        };
        let wants_stream = body_str.contains("\"stream\":true") || body_str.contains("\"stream\": true");
        if wants_stream {
            let split = text.len() / 2;
            let (p1, p2) = if text.is_char_boundary(split) {
                text.split_at(split)
            } else {
                (text.as_str(), "")
            };
            let ev_start = serde_json::json!({
                "type": "message_start",
                "message": { "id": "msg_mock", "type": "message", "role": "assistant", "usage": { "input_tokens": inp } }
            });
            let ev_d1 = serde_json::json!({
                "type": "content_block_delta", "index": 0,
                "delta": { "type": "text_delta", "text": p1 }
            });
            let ev_d2 = serde_json::json!({
                "type": "content_block_delta", "index": 0,
                "delta": { "type": "text_delta", "text": p2 }
            });
            let ev_end = serde_json::json!({
                "type": "message_delta",
                "delta": { "stop_reason": "end_turn" },
                "usage": { "output_tokens": outp }
            });
            let sse = format!(
                "event: message_start\ndata: {ev_start}\n\n\
                 event: content_block_delta\ndata: {ev_d1}\n\n\
                 event: content_block_delta\ndata: {ev_d2}\n\n\
                 event: message_delta\ndata: {ev_end}\n\n\
                 event: message_stop\ndata: {{\"type\":\"message_stop\"}}\n\n"
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                sse.len(),
                sse
            );
            let _ = s.write_all(http.as_bytes());
        } else {
            let body = serde_json::json!({
                "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
                "content": [{ "type": "text", "text": text }],
                "stop_reason": "end_turn",
                "usage": { "input_tokens": inp, "output_tokens": outp }
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(http.as_bytes());
        }
    }
}
