//! mock Anthropic Messages 上游(spec M3b §3.2):固定响应+固定 usage,make test
//! 确定性判据的上游。env 可调:MOCK_TEXT/MOCK_INPUT/MOCK_OUTPUT(缺省 mock-reply/100/20)。
use std::io::{Read, Write};

fn main() {
    let text = std::env::var("MOCK_TEXT").unwrap_or_else(|_| "mock-reply".into());
    let inp: u64 = std::env::var("MOCK_INPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(100);
    let outp: u64 = std::env::var("MOCK_OUTPUT").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
    let l = std::net::TcpListener::bind("127.0.0.1:8300").expect("mock bind 8300");
    loop {
        let Ok((mut s, _)) = l.accept() else { continue };
        // 读到请求头结束即答(mock 不解析请求体;Connection: close 单响应语义)
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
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
