//! 上游调用(spec M3b §3.2):anthropic(rustls,WebPki 内嵌根)与 mock(明文)
//! 统一 Anthropic Messages 请求/响应形状——mock-upstream 产同形 JSON,解析单轨。

use crate::Config;
use std::time::Duration;

/// 发起调用,返回 (text, input_tokens, output_tokens)。错误一律 String(含状态码),
/// 由 handle 包成 GatewayResponse::Err{code:0}。
pub fn call_messages(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let agent = build_agent();
    let body = serde_json::json!({
        "model": cfg.model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": [{ "role": "user", "content": prompt }],
    })
    .to_string();
    let mut req = agent
        .post(&cfg.upstream_url)
        .header("content-type", "application/json");
    // mock(环回)不带凭据头;anthropic 缺 key 时仍发无凭据请求——上游 401 即诚实错误向上
    if !cfg.upstream_url.starts_with("http://127.0.0.1") {
        if let Some(k) = &cfg.api_key {
            req = req.header("x-api-key", k).header("anthropic-version", "2023-06-01");
        }
    }
    match req.send(body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            parse_message_response(&text)
        }
        // ureq v3.5.2:非 2xx → Err(StatusCode(code))——401/403 是上游诚实回绝
        // (3.5.2 变体不携带 Response,body 不可读;偏离 brief 的 StatusCode(code, resp) 形态)
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// M5:OpenAI 兼容调用(llama-server /v1/chat/completions;local 上游专用)。
/// usage 字段名与 anthropic 不同(prompt_tokens/completion_tokens),双协议并存
/// 不合并——mock 形状(x.x 内环固定 usage)继续走 call_messages。
pub fn call_openai(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let url = cfg.local_url.as_deref().ok_or("local 上游未配置")?;
    let agent = build_agent();
    let body = serde_json::json!({
        "model": "local",
        "max_tokens": max_tokens,
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": prompt }
        ]
    })
    .to_string();
    match agent.post(url).header("content-type", "application/json").send(&body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let it = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            let ot = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
            Ok((content, it, ot))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// 探针自检(spec §3.7):无凭据外发,401/403 = DNS+TCP+TLS+HTTP 全通。
/// 返回进程退出码(0=通)。
pub fn probe(cfg: &Config) -> i32 {
    match call_messages(cfg, "probe", "probe", 8) {
        Err(e) if e.contains("http 401") || e.contains("http 403") => {
            println!("PROBE-OK {e}");
            0
        }
        other => {
            println!("PROBE-FAIL {other:?}");
            1
        }
    }
}

fn build_agent() -> ureq::Agent {
    // WebPki(Mozilla 根)是 RootCerts 默认值——静态内嵌,不依赖 guest 证书文件。
    // fix-now I-1:ureq 3.5.2 各超时默认全 None,上游停摆(TCP 建连后静默)会永久
    // 卡死 gateway 的单线程 accept 循环——per_call 60s 量级兜底(覆盖 DNS+建连+
    // 请求+响应全程);mock 上游毫秒级应答不受影响。
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder().timeout_per_call(Some(Duration::from_secs(60))).build(),
    )
}

/// Anthropic Messages 响应 → (content[0].text, usage.input_tokens, usage.output_tokens)
fn parse_message_response(body: &str) -> Result<(String, u64, u64), String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("响应非 JSON: {e}"))?;
    let text = v["content"][0]["text"]
        .as_str()
        .ok_or_else(|| format!("响应缺 content[0].text: {}", truncate(body, 200)))?
        .to_string();
    let it = v["usage"]["input_tokens"].as_u64().ok_or("响应缺 usage.input_tokens")?;
    let ot = v["usage"]["output_tokens"].as_u64().ok_or("响应缺 usage.output_tokens")?;
    Ok((text, it, ot))
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_and_mock_response_shape() {
        // mock-upstream 产的同形 JSON(mock 模式确定性判据的解析单轨)
        let body = serde_json::json!({
            "id": "msg_mock", "type": "message", "role": "assistant", "model": "mock",
            "content": [{ "type": "text", "text": "mock-reply" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 100, "output_tokens": 20 }
        })
        .to_string();
        let (text, it, ot) = parse_message_response(&body).unwrap();
        assert_eq!((text.as_str(), it, ot), ("mock-reply", 100, 20));
        assert!(parse_message_response("{\"bad\":1}").is_err());
    }
}
