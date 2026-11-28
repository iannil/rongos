//! 上游调用(spec M3b §3.2;M6 增加瞬态重试与熔断器):
//! anthropic(rustls,WebPki 内嵌根)与 mock(明文)统一 Anthropic Messages 形状,
//! local 上游走 OpenAI 兼容协议(/v1/chat/completions)。

use crate::Config;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 熔断器(M6):连续瞬态失败达到阈值后短路上游,避免慢失败拖垮并发连接池;
/// 冷却期满放行单次探测(HalfOpen),成功即恢复 Closed。
#[derive(Debug)]
enum BreakerPhase {
    Closed { failures: u32 },
    Open { opened_at: Instant },
    HalfOpen,
}

pub struct CircuitBreaker {
    phase: Mutex<BreakerPhase>,
    failure_threshold: u32,
    cooldown: Duration,
}

impl CircuitBreaker {
    pub fn new(failure_threshold: u32, cooldown: Duration) -> Self {
        Self {
            phase: Mutex::new(BreakerPhase::Closed { failures: 0 }),
            failure_threshold: failure_threshold.max(1),
            cooldown,
        }
    }

    pub fn default_production() -> Self {
        Self::new(5, Duration::from_secs(30))
    }

    /// 是否允许本次请求穿透到远端上游
    pub fn allow(&self) -> bool {
        let mut p = self.phase.lock().unwrap();
        match *p {
            BreakerPhase::Closed { .. } => true,
            BreakerPhase::Open { opened_at } => {
                if opened_at.elapsed() >= self.cooldown {
                    *p = BreakerPhase::HalfOpen;
                    true
                } else {
                    false
                }
            }
            BreakerPhase::HalfOpen => false,
        }
    }

    pub fn record_success(&self) {
        let mut p = self.phase.lock().unwrap();
        *p = BreakerPhase::Closed { failures: 0 };
    }

    pub fn record_failure(&self) {
        let mut p = self.phase.lock().unwrap();
        match *p {
            BreakerPhase::Closed { failures } => {
                let next = failures + 1;
                if next >= self.failure_threshold {
                    *p = BreakerPhase::Open { opened_at: Instant::now() };
                } else {
                    *p = BreakerPhase::Closed { failures: next };
                }
            }
            BreakerPhase::HalfOpen => {
                *p = BreakerPhase::Open { opened_at: Instant::now() };
            }
            BreakerPhase::Open { .. } => {}
        }
    }
}

/// 判定上游错误是否属于可重试的瞬态错误(429/5xx/网络超时);
/// 400/401/403/404 为确定性错误,立即返回不重试。
pub fn is_transient_error(err: &str) -> bool {
    if let Some(rest) = err.strip_prefix("http ") {
        if let Ok(code) = rest.trim().parse::<u16>() {
            return code == 429 || (500..=599).contains(&code);
        }
    }
    // 响应解析失败不重试;其余 I/O/连接/超时视为瞬态
    !err.starts_with("响应")
}

/// 带指数退避的瞬态重试包装(默认最多重试 2 次,共 3 次尝试)
pub fn with_retry<F>(max_retries: u32, base_backoff: Duration, mut f: F) -> Result<(String, u64, u64), String>
where
    F: FnMut() -> Result<(String, u64, u64), String>,
{
    let mut attempt = 0;
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) if attempt < max_retries && is_transient_error(&e) => {
                let sleep_ms = base_backoff.as_millis() as u64 * (1u64 << attempt);
                if sleep_ms > 0 {
                    std::thread::sleep(Duration::from_millis(sleep_ms));
                }
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// 发起单轮调用(向后兼容 M3b/M6)
pub fn call_messages(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let (text, it, ot, _) = call_messages_ext(cfg, system, prompt, &[], &[], None, max_tokens)?;
    Ok((text, it, ot))
}

/// M10:多轮 messages + tools(tool-calling) + 按请求模型覆盖,返回 (text, input_tokens, output_tokens, tool_calls)
pub fn call_messages_ext(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let mut attempt = 0;
    loop {
        match call_messages_once_ext(cfg, system, prompt, messages, tools, model_override, max_tokens) {
            Ok(v) => return Ok(v),
            Err(e) if attempt < 2 && is_transient_error(&e) => {
                std::thread::sleep(Duration::from_millis(200 * (1u64 << attempt)));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

/// 单次调用(无重试,供探针与重试包装调用)
pub fn call_messages_once(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let (text, it, ot, _) = call_messages_once_ext(cfg, system, prompt, &[], &[], None, max_tokens)?;
    Ok((text, it, ot))
}

pub fn call_messages_once_ext(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let agent = build_agent();
    let msgs_val = if messages.is_empty() {
        serde_json::json!([{ "role": "user", "content": prompt }])
    } else {
        serde_json::to_value(messages).map_err(|e| e.to_string())?
    };
    let mut payload = serde_json::json!({
        "model": model_override.unwrap_or(&cfg.model),
        "max_tokens": max_tokens,
        "system": system,
        "messages": msgs_val,
    });
    if !tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(tools.to_vec());
    }
    let body = payload.to_string();
    let mut req = agent
        .post(&cfg.upstream_url)
        .header("content-type", "application/json");
    if !cfg.upstream_url.starts_with("http://127.0.0.1") {
        if let Some(k) = &cfg.api_key {
            req = req.header("x-api-key", k).header("anthropic-version", "2023-06-01");
        }
    }
    match req.send(body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            parse_message_response_ext(&text)
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// M5/M10:OpenAI 兼容调用(local 上游,支持多轮 messages + tools)
pub fn call_openai(cfg: &Config, system: &str, prompt: &str, max_tokens: u32) -> Result<(String, u64, u64), String> {
    let (text, it, ot, _) = call_openai_ext(cfg, system, prompt, &[], &[], None, max_tokens)?;
    Ok((text, it, ot))
}

pub fn call_openai_ext(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let url = cfg.local_url.as_deref().ok_or("local 上游未配置")?;
    let agent = build_agent();
    let mut all_msgs = vec![serde_json::json!({ "role": "system", "content": system })];
    if messages.is_empty() {
        all_msgs.push(serde_json::json!({ "role": "user", "content": prompt }));
    } else {
        for m in messages {
            all_msgs.push(serde_json::json!({ "role": m.role, "content": m.content }));
        }
    }
    let mut payload = serde_json::json!({
        "model": model_override.unwrap_or("local"),
        "max_tokens": max_tokens,
        "messages": all_msgs,
    });
    if !tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(tools.to_vec());
    }
    let body = payload.to_string();
    match agent.post(url).header("content-type", "application/json").send(&body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let tool_calls = v["choices"][0]["message"]["tool_calls"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let it = v["usage"]["prompt_tokens"].as_u64().unwrap_or(0);
            let ot = v["usage"]["completion_tokens"].as_u64().unwrap_or(0);
            Ok((content, it, ot, tool_calls))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// 探针自检(spec §3.7):无凭据外发(单次无重试),401/403 = DNS+TCP+TLS+HTTP 全通。
pub fn probe(cfg: &Config) -> i32 {
    match call_messages_once(cfg, "probe", "probe", 8) {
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
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder().timeout_per_call(Some(Duration::from_secs(60))).build(),
    )
}

/// Anthropic Messages 响应 → (text, input_tokens, output_tokens, tool_calls)
fn parse_message_response_ext(body: &str) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let v: serde_json::Value = serde_json::from_str(body).map_err(|e| format!("响应非 JSON: {e}"))?;
    let blocks = v["content"]
        .as_array()
        .ok_or_else(|| format!("响应缺 content 数组: {}", truncate(body, 200)))?;
    let mut text_parts = Vec::new();
    let mut tool_calls = Vec::new();
    for b in blocks {
        match b["type"].as_str() {
            Some("text") => {
                if let Some(t) = b["text"].as_str() {
                    text_parts.push(t);
                }
            }
            Some("tool_use") => tool_calls.push(b.clone()),
            _ => {}
        }
    }
    if text_parts.is_empty() && tool_calls.is_empty() {
        return Err(format!("响应缺 text 或 tool_use 块: {}", truncate(body, 200)));
    }
    let it = v["usage"]["input_tokens"].as_u64().ok_or("响应缺 usage.input_tokens")?;
    let ot = v["usage"]["output_tokens"].as_u64().ok_or("响应缺 usage.output_tokens")?;
    Ok((text_parts.join("\n"), it, ot, tool_calls))
}

#[cfg(test)]
fn parse_message_response(body: &str) -> Result<(String, u64, u64), String> {
    let (t, it, ot, _) = parse_message_response_ext(body)?;
    Ok((t, it, ot))
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_anthropic_and_mock_response_shape() {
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

        // M10:解析 Anthropic tool_use 块
        let tool_body = serde_json::json!({
            "content": [
                { "type": "text", "text": "calling tool" },
                { "type": "tool_use", "id": "tu_1", "name": "get_time", "input": {"tz": "UTC"} }
            ],
            "usage": { "input_tokens": 50, "output_tokens": 30 }
        })
        .to_string();
        let (t, it, ot, tc) = parse_message_response_ext(&tool_body).unwrap();
        assert_eq!((t.as_str(), it, ot, tc.len()), ("calling tool", 50, 30, 1));
        assert_eq!(tc[0]["name"], "get_time");
    }

    #[test]
    fn retry_only_on_transient_errors() {
        assert!(is_transient_error("http 503"));
        assert!(is_transient_error("http 429"));
        assert!(is_transient_error("connection reset"));
        assert!(!is_transient_error("http 401"));
        assert!(!is_transient_error("http 403"));
        assert!(!is_transient_error("http 400"));
        assert!(!is_transient_error("响应缺 content[0].text"));

        // 瞬态失败 2 次后第 3 次成功
        let mut calls = 0;
        let r = with_retry(2, Duration::from_millis(0), || {
            calls += 1;
            if calls < 3 { Err("http 503".into()) } else { Ok(("ok".into(), 10, 5)) }
        });
        assert_eq!(calls, 3);
        assert_eq!(r.unwrap().0, "ok");

        // 401 确定性失败立即返回,不重试
        let mut auth_calls = 0;
        let r = with_retry(2, Duration::from_millis(0), || {
            auth_calls += 1;
            Err("http 401".into())
        });
        assert_eq!(auth_calls, 1);
        assert_eq!(r.unwrap_err(), "http 401");
    }

    #[test]
    fn circuit_breaker_opens_and_recovers() {
        let cb = CircuitBreaker::new(2, Duration::from_millis(30));
        assert!(cb.allow());
        cb.record_failure();
        assert!(cb.allow(), "1 次失败未达阈值");
        cb.record_failure();
        assert!(!cb.allow(), "2 次失败应熔断");
        std::thread::sleep(Duration::from_millis(40));
        assert!(cb.allow(), "冷却后进入 HalfOpen 放行单次探测");
        assert!(!cb.allow(), "HalfOpen 期间拒绝并发探测");
        cb.record_success();
        assert!(cb.allow(), "探测成功恢复 Closed");
    }
}
