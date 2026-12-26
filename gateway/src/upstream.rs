//! 上游调用(spec M3b §3.2;M6 增加瞬态重试与熔断器):
//! anthropic(rustls,WebPki 内嵌根)与 mock(明文)统一 Anthropic Messages 形状,
//! local 上游走 OpenAI 兼容协议(/v1/chat/completions)。

use crate::{Config, Provider};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// M11:流式单块增量(text 片段和/或完成的 tool_call)
#[derive(Debug, Clone, PartialEq)]
pub struct StreamChunk {
    pub text_delta: String,
    pub tool_calls_delta: Vec<serde_json::Value>,
}

/// M11:流式调用最终汇总(正常结束或被取消)
#[derive(Debug, Clone, PartialEq)]
pub struct StreamOutcome {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub tool_calls: Vec<serde_json::Value>,
    pub cancelled: bool,
}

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

    /// 配置热重载后调用:回到 Closed、失败计数清零。
    /// 重载意味着上游地址 / 密钥可能已变,旧失败不再算数。
    pub fn reset(&self) {
        *self.phase.lock().unwrap() = BreakerPhase::Closed { failures: 0 };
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

/// M12:将 rongos 规范 tool 定义({name, description, input_schema})自动适配为 OpenAI tools 格式
pub fn to_openai_tools(tools: &[serde_json::Value]) -> Vec<serde_json::Value> {
    tools
        .iter()
        .map(|t| {
            if t["type"].as_str() == Some("function") {
                t.clone()
            } else {
                serde_json::json!({
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description").cloned().unwrap_or_else(|| serde_json::json!("")),
                        "parameters": t.get("input_schema").or_else(|| t.get("parameters")).cloned().unwrap_or_else(|| serde_json::json!({"type": "object", "properties": {}})),
                    }
                })
            }
        })
        .collect()
}

/// M12:将 rongos 规范多轮消息(含 Anthropic 风格 tool_use / tool_result 块)透明翻译为 OpenAI Chat Completions 消息数组
pub fn to_openai_messages(system: &str, prompt: &str, messages: &[abi::LlmMessage]) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if !system.is_empty() {
        out.push(serde_json::json!({ "role": "system", "content": system }));
    }
    if messages.is_empty() {
        out.push(serde_json::json!({ "role": "user", "content": prompt }));
        return out;
    }
    for m in messages {
        if let Some(arr) = m.content.as_array() {
            if m.role == "assistant" {
                let mut text_parts = Vec::new();
                let mut tcs = Vec::new();
                for b in arr {
                    match b["type"].as_str() {
                        Some("text") => {
                            if let Some(t) = b["text"].as_str() {
                                if !t.is_empty() {
                                    text_parts.push(t);
                                }
                            }
                        }
                        Some("tool_use") => {
                            let args_str = serde_json::to_string(&b["input"]).unwrap_or_else(|_| "{}".into());
                            tcs.push(serde_json::json!({
                                "id": b["id"].as_str().unwrap_or(""),
                                "type": "function",
                                "function": {
                                    "name": b["name"].as_str().unwrap_or(""),
                                    "arguments": args_str,
                                }
                            }));
                        }
                        _ => {}
                    }
                }
                let mut msg = serde_json::json!({
                    "role": "assistant",
                    "content": if text_parts.is_empty() { serde_json::Value::Null } else { serde_json::json!(text_parts.join("\n")) },
                });
                if !tcs.is_empty() {
                    msg["tool_calls"] = serde_json::Value::Array(tcs);
                }
                out.push(msg);
                continue;
            }
            if m.role == "user" && arr.iter().any(|b| b["type"].as_str() == Some("tool_result")) {
                let mut user_texts = Vec::new();
                for b in arr {
                    if b["type"].as_str() == Some("tool_result") {
                        let content_str = match &b["content"] {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        out.push(serde_json::json!({
                            "role": "tool",
                            "tool_call_id": b["tool_use_id"].as_str().unwrap_or(""),
                            "content": content_str,
                        }));
                    } else if b["type"].as_str() == Some("text") {
                        if let Some(t) = b["text"].as_str() {
                            user_texts.push(t);
                        }
                    }
                }
                if !user_texts.is_empty() {
                    out.push(serde_json::json!({ "role": "user", "content": user_texts.join("\n") }));
                }
                continue;
            }
        }
        out.push(serde_json::json!({ "role": m.role, "content": m.content }));
    }
    out
}

/// M12:将 OpenAI tool_call 归一化为 rongos 统一格式({type:"tool_use", id, name, input})
pub fn normalize_openai_tool_call(tc: &serde_json::Value) -> serde_json::Value {
    if tc["type"].as_str() == Some("tool_use") {
        return tc.clone();
    }
    let id = tc["id"].as_str().unwrap_or("").to_string();
    let name = tc["function"]["name"].as_str().unwrap_or("").to_string();
    let input = match &tc["function"]["arguments"] {
        serde_json::Value::String(s) => serde_json::from_str(s).unwrap_or_else(|_| serde_json::json!({})),
        other if !other.is_null() => other.clone(),
        _ => serde_json::json!({}),
    };
    serde_json::json!({
        "type": "tool_use",
        "id": id,
        "name": name,
        "input": input,
    })
}

/// M12:主上游统一分发(按 cfg.provider 路由至 Anthropic 或 OpenAI 兼容端点,均带瞬态指数退避重试)
pub fn call_primary_ext(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    call_primary_ext_policy(false, cfg, system, prompt, messages, tools, model_override, max_tokens)
}

pub(crate) fn call_primary_ext_policy(
    strict: bool,
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    match cfg.provider {
        Provider::Anthropic if strict => call_messages_once_ext(cfg, system, prompt, messages, tools, model_override, max_tokens),
        Provider::Anthropic => call_messages_ext(cfg, system, prompt, messages, tools, model_override, max_tokens),
        Provider::OpenAi => {
            let mut attempt = 0;
            loop {
                match call_openai_url_ext_policy(
                    strict,
                    &cfg.upstream_url,
                    cfg.api_key.as_deref(),
                    &cfg.model,
                    system,
                    prompt,
                    messages,
                    tools,
                    model_override,
                    max_tokens,
                    Timeouts::DEFAULT,
                ) {
                    Ok(v) => return Ok(v),
                    Err(e) if !strict && attempt < 2 && is_transient_error(&e) => {
                        std::thread::sleep(Duration::from_millis(200 * (1u64 << attempt)));
                        attempt += 1;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }
}

/// M12:主上游流式统一分发(Anthropic SSE 或 OpenAI 兼容 SSE)
pub fn call_primary_stream<F>(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    call_primary_stream_policy(false, cfg, system, prompt, messages, tools, model_override, max_tokens, cancel, on_chunk)
}

pub(crate) fn call_primary_stream_policy<F>(
    strict: bool,
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    match cfg.provider {
        Provider::Anthropic => {
            call_messages_stream_policy(strict, cfg, system, prompt, messages, tools, model_override, max_tokens, cancel, on_chunk)
        }
        Provider::OpenAi => call_openai_url_stream_policy(
            strict,
            &cfg.upstream_url,
            cfg.api_key.as_deref(),
            &cfg.model,
            system,
            prompt,
            messages,
            tools,
            model_override,
            max_tokens,
            cancel,
            on_chunk,
            Timeouts::DEFAULT,
        ),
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
    call_openai_ext_policy(false, cfg, system, prompt, messages, tools, model_override, max_tokens)
}

pub(crate) fn call_openai_ext_policy(
    strict: bool,
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let url = cfg.local_url.as_deref().ok_or("local 上游未配置")?;
    // 线 2(L2-14):本地调用一律用 RONGOS_LLM_LOCAL_MODEL,忽略调用方给的模型名
    let model = cfg.local_model.as_deref().unwrap_or("local");
    let _ = model_override;
    call_openai_url_ext_policy(strict, url, None, model, system, prompt, messages, tools, None, max_tokens, Timeouts::LOCAL_NONSTREAM)
}

#[allow(clippy::too_many_arguments)]
pub fn call_openai_url_ext(
    url: &str,
    api_key: Option<&str>,
    default_model: &str,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    timeouts: Timeouts,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    call_openai_url_ext_policy(false, url, api_key, default_model, system, prompt, messages, tools, model_override, max_tokens, timeouts)
}

pub(crate) fn call_openai_url_ext_policy(
    strict: bool,
    url: &str,
    api_key: Option<&str>,
    default_model: &str,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    timeouts: Timeouts,
) -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
    let agent = build_agent_with(timeouts);
    let all_msgs = to_openai_messages(system, prompt, messages);
    let mut payload = serde_json::json!({
        "model": model_override.unwrap_or(default_model),
        "max_tokens": max_tokens,
        "messages": all_msgs,
    });
    if !tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(to_openai_tools(tools));
    }
    let body = payload.to_string();
    let mut req = agent.post(url).header("content-type", "application/json");
    if let Some(k) = api_key {
        req = req.header("authorization", &format!("Bearer {k}"));
    }
    match req.send(&body) {
        Ok(mut resp) => {
            let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
            let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("响应非 JSON: {e}"))?;
            let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let tool_calls = v["choices"][0]["message"]["tool_calls"]
                .as_array()
                .map(|arr| arr.iter().map(normalize_openai_tool_call).collect())
                .unwrap_or_default();
            let (it, ot) = openai_usage(&v, strict)?;
            Ok((content, it, ot, tool_calls))
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

fn openai_usage(v: &serde_json::Value, strict: bool) -> Result<(u64, u64), String> {
    let input = v["usage"]["prompt_tokens"].as_u64();
    let output = v["usage"]["completion_tokens"].as_u64();
    if strict && (input.is_none() || output.is_none()) {
        return Err("响应缺完整 usage".into());
    }
    Ok((input.unwrap_or(0), output.unwrap_or(0)))
}

/// 15.2:Embedding 上游响应(向量 + 可选用量)
#[derive(Clone, Debug, PartialEq)]
pub struct EmbeddingReply {
    pub vectors: Vec<Vec<f32>>,
    pub usage_tokens: Option<u64>,
}

/// 15.2:Embedding 上游失败分类——已确认未消费(4xx/未外发) vs 已可能发出、用量未知
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmbeddingFailure {
    Unconsumed(String),
    Unknown(String),
}

/// 15.2:OpenAI 兼容 `/embeddings` 调用(单次,不重试、不换边;失败分类交由网关记账)。
/// 请求体 `{"model":..., "input":[...]}`(给 dimensions 时加 `"dimensions"`);用量取
/// `usage.total_tokens`,缺则 `usage.prompt_tokens`,两者都缺为未知(`None`)。
pub fn call_embedding(
    cfg: &Config,
    model: &str,
    inputs: &[String],
    dimensions: Option<u32>,
) -> Result<EmbeddingReply, EmbeddingFailure> {
    let Some(url) = cfg.embedding_url.as_deref() else {
        return Err(EmbeddingFailure::Unconsumed("embedding 上游未配置".into()));
    };
    let agent = build_agent_with(Timeouts::LOCAL_NONSTREAM);
    let mut payload = serde_json::json!({ "model": model, "input": inputs });
    if let Some(d) = dimensions {
        payload["dimensions"] = serde_json::json!(d);
    }
    let body = payload.to_string();
    let mut req = agent.post(url).header("content-type", "application/json");
    if let Some(k) = cfg.api_key.as_deref() {
        req = req.header("authorization", &format!("Bearer {k}"));
    }
    match req.send(&body) {
        Ok(mut resp) => {
            let text = match resp.body_mut().read_to_string() {
                Ok(t) => t,
                Err(e) => return Err(EmbeddingFailure::Unknown(e.to_string())),
            };
            let v: serde_json::Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(e) => return Err(EmbeddingFailure::Unknown(format!("响应非 JSON: {e}"))),
            };
            let vectors: Vec<Vec<f32>> = v["data"]
                .as_array()
                .map(|arr| arr.iter().map(parse_embedding_vector).collect())
                .unwrap_or_default();
            let usage_tokens = v["usage"]["total_tokens"]
                .as_u64()
                .or_else(|| v["usage"]["prompt_tokens"].as_u64());
            Ok(EmbeddingReply { vectors, usage_tokens })
        }
        Err(ureq::Error::StatusCode(code)) => {
            let msg = format!("http {code}");
            if (400..500).contains(&code) {
                Err(EmbeddingFailure::Unconsumed(msg))
            } else {
                Err(EmbeddingFailure::Unknown(msg))
            }
        }
        Err(e) => Err(EmbeddingFailure::Unknown(e.to_string())),
    }
}

/// 15.2:解析单条向量;`embedding` 缺项、非数组或含非数值分量时按空向量处理(由网关维度校验拒绝)
fn parse_embedding_vector(item: &serde_json::Value) -> Vec<f32> {
    let Some(arr) = item["embedding"].as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for x in arr {
        match x.as_f64() {
            Some(n) => out.push(n as f32),
            None => return Vec::new(),
        }
    }
    out
}

/// 探针自检(spec §3.7):无凭据外发(单次无重试),401/403 = DNS+TCP+TLS+HTTP 全通。
pub fn probe(cfg: &Config) -> i32 {
    let res = match cfg.provider {
        Provider::Anthropic => call_messages_once(cfg, "probe", "probe", 8),
        Provider::OpenAi => call_openai_url_ext(
            &cfg.upstream_url,
            None,
            &cfg.model,
            "probe",
            "probe",
            &[],
            &[],
            None,
            8,
            Timeouts::DEFAULT,
        )
        .map(|(t, it, ot, _)| (t, it, ot)),
    };
    match res {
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

/// M11:Anthropic Messages 流式调用("stream": true),逐 SSE 事件回调 on_chunk;
/// 当 cancel 置位或 on_chunk 返回 false 时立刻中断并关闭上游流。
pub fn call_messages_stream<F>(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    call_messages_stream_policy(false, cfg, system, prompt, messages, tools, model_override, max_tokens, cancel, on_chunk)
}

pub(crate) fn call_messages_stream_policy<F>(
    strict: bool,
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    if cancel.load(Ordering::Relaxed) {
        return Ok(StreamOutcome {
            text: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: vec![],
            cancelled: true,
        });
    }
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
        "stream": true,
    });
    if !tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(tools.to_vec());
    }
    let body = payload.to_string();
    let mut req = agent
        .post(&cfg.upstream_url)
        .header("content-type", "application/json")
        .header("accept", "text/event-stream");
    if !cfg.upstream_url.starts_with("http://127.0.0.1") {
        if let Some(k) = &cfg.api_key {
            req = req.header("x-api-key", k).header("anthropic-version", "2023-06-01");
        }
    }
    match req.send(body) {
        Ok(resp) => {
            let reader = BufReader::new(resp.into_body().into_reader());
            parse_anthropic_sse_stream_policy(strict, reader, cancel, on_chunk)
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// M11:OpenAI 兼容流式调用(local 上游,"stream": true)
pub fn call_openai_stream<F>(
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    call_openai_stream_policy(false, cfg, system, prompt, messages, tools, model_override, max_tokens, cancel, on_chunk)
}

pub(crate) fn call_openai_stream_policy<F>(
    strict: bool,
    cfg: &Config,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    let url = cfg.local_url.as_deref().ok_or("local 上游未配置")?;
    // 线 2(L2-14):本地调用一律用 RONGOS_LLM_LOCAL_MODEL,忽略调用方给的模型名
    let model = cfg.local_model.as_deref().unwrap_or("local");
    let _ = model_override;
    call_openai_url_stream_policy(strict, url, None, model, system, prompt, messages, tools, None, max_tokens, cancel, on_chunk, Timeouts::LOCAL_STREAM)
}

/// M12:OpenAI 兼容流式调用(支持远端 DeepSeek/Qwen/OpenRouter Bearer 鉴权 + stream_options.include_usage)
#[allow(clippy::too_many_arguments)]
pub fn call_openai_url_stream<F>(
    url: &str,
    api_key: Option<&str>,
    default_model: &str,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
    timeouts: Timeouts,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    call_openai_url_stream_policy(false, url, api_key, default_model, system, prompt, messages, tools, model_override, max_tokens, cancel, on_chunk, timeouts)
}

pub(crate) fn call_openai_url_stream_policy<F>(
    strict: bool,
    url: &str,
    api_key: Option<&str>,
    default_model: &str,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model_override: Option<&str>,
    max_tokens: u32,
    cancel: &AtomicBool,
    on_chunk: F,
    timeouts: Timeouts,
) -> Result<StreamOutcome, String>
where
    F: FnMut(StreamChunk) -> bool,
{
    if cancel.load(Ordering::Relaxed) {
        return Ok(StreamOutcome {
            text: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            tool_calls: vec![],
            cancelled: true,
        });
    }
    let agent = build_agent_with(timeouts);
    let all_msgs = to_openai_messages(system, prompt, messages);
    let mut payload = serde_json::json!({
        "model": model_override.unwrap_or(default_model),
        "max_tokens": max_tokens,
        "messages": all_msgs,
        "stream": true,
    });
    if strict || api_key.is_some() {
        payload["stream_options"] = serde_json::json!({ "include_usage": true });
    }
    if !tools.is_empty() {
        payload["tools"] = serde_json::Value::Array(to_openai_tools(tools));
    }
    let body = payload.to_string();
    let mut req = agent
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "text/event-stream");
    if let Some(k) = api_key {
        req = req.header("authorization", &format!("Bearer {k}"));
    }
    match req.send(&body) {
        Ok(resp) => {
            let reader = BufReader::new(resp.into_body().into_reader());
            parse_openai_sse_stream_policy(strict, reader, cancel, on_chunk)
        }
        Err(ureq::Error::StatusCode(code)) => Err(format!("http {code}")),
        Err(e) => Err(e.to_string()),
    }
}

/// 纯函数 Anthropic SSE 解析器(兼容非流式 JSON 单体响应回落)
pub fn parse_anthropic_sse_stream<R: BufRead, F: FnMut(StreamChunk) -> bool>(
    reader: R,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String> {
    parse_anthropic_sse_stream_policy(false, reader, cancel, on_chunk)
}

pub(crate) fn parse_anthropic_sse_stream_policy<R: BufRead, F: FnMut(StreamChunk) -> bool>(
    strict: bool,
    mut reader: R,
    cancel: &AtomicBool,
    mut on_chunk: F,
) -> Result<StreamOutcome, String> {
    let mut full_text = String::new();
    let mut input_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut tool_calls: Vec<serde_json::Value> = Vec::new();
    let mut pending_tools: BTreeMap<usize, (String, String, String)> = BTreeMap::new();
    let mut cancelled = false;
    let mut line = String::new();
    let mut saw_non_empty = false;
    let mut final_usage = false;
    let mut have_input = false;

    loop {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 非 SSE 兜底:上游直接返回普通 JSON 响应体
        if !saw_non_empty && trimmed.starts_with('{') {
            let mut rest = String::from(trimmed);
            if reader.read_to_string(&mut rest).is_err() && strict { return Err("响应流中断".into()); }
            let (text, it, ot, tcs) = parse_message_response_ext(&rest)?;
            let keep = on_chunk(StreamChunk {
                text_delta: text.clone(),
                tool_calls_delta: tcs.clone(),
            });
            return Ok(StreamOutcome {
                text,
                input_tokens: it,
                output_tokens: ot,
                tool_calls: tcs,
                cancelled: !keep || cancel.load(Ordering::Relaxed),
            });
        }
        saw_non_empty = true;
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(data) else {
            if strict { return Err("响应流事件截断或损坏".into()); }
            continue;
        };
        match v["type"].as_str() {
            Some("message_start") => {
                if let Some(it) = v["message"]["usage"]["input_tokens"].as_u64() {
                    input_tokens = it;
                    have_input = true;
                }
                if let Some(ot) = v["message"]["usage"]["output_tokens"].as_u64() {
                    output_tokens = ot;
                }
            }
            Some("content_block_start") => {
                final_usage = false;
                let idx = v["index"].as_u64().unwrap_or(0) as usize;
                let cb = &v["content_block"];
                if cb["type"].as_str() == Some("tool_use") {
                    let id = cb["id"].as_str().unwrap_or("").to_string();
                    let name = cb["name"].as_str().unwrap_or("").to_string();
                    pending_tools.insert(idx, (id, name, String::new()));
                } else if cb["type"].as_str() == Some("text") {
                    if let Some(t) = cb["text"].as_str() {
                        if !t.is_empty() {
                            full_text.push_str(t);
                            if !on_chunk(StreamChunk {
                                text_delta: t.to_string(),
                                tool_calls_delta: vec![],
                            }) {
                                cancelled = true;
                                break;
                            }
                        }
                    }
                }
            }
            Some("content_block_delta") => {
                final_usage = false;
                let idx = v["index"].as_u64().unwrap_or(0) as usize;
                let delta = &v["delta"];
                match delta["type"].as_str() {
                    Some("text_delta") => {
                        if let Some(t) = delta["text"].as_str() {
                            if !t.is_empty() {
                                full_text.push_str(t);
                                if !on_chunk(StreamChunk {
                                    text_delta: t.to_string(),
                                    tool_calls_delta: vec![],
                                }) {
                                    cancelled = true;
                                    break;
                                }
                            }
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(part) = delta["partial_json"].as_str() {
                            if let Some(entry) = pending_tools.get_mut(&idx) {
                                entry.2.push_str(part);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Some("content_block_stop") => {
                let idx = v["index"].as_u64().unwrap_or(0) as usize;
                if let Some((id, name, raw_input)) = pending_tools.remove(&idx) {
                    let input: serde_json::Value = if raw_input.trim().is_empty() {
                        serde_json::json!({})
                    } else {
                        serde_json::from_str(&raw_input).unwrap_or_else(|_| serde_json::json!({}))
                    };
                    let tc = serde_json::json!({
                        "type": "tool_use",
                        "id": id,
                        "name": name,
                        "input": input,
                    });
                    tool_calls.push(tc.clone());
                    if !on_chunk(StreamChunk {
                        text_delta: String::new(),
                        tool_calls_delta: vec![tc],
                    }) {
                        cancelled = true;
                        break;
                    }
                }
            }
            Some("message_delta") => {
                final_usage = v["usage"]["output_tokens"].as_u64().is_some();
                if let Some(ot) = v["usage"]["output_tokens"].as_u64() {
                    output_tokens = ot;
                }
                if let Some(it) = v["usage"]["input_tokens"].as_u64() {
                    input_tokens = it;
                    have_input = true;
                }
            }
            Some("message_stop") => {
                break;
            }
            Some("error") => {
                let msg = v["error"]["message"]
                    .as_str()
                    .unwrap_or("upstream stream error");
                return Err(format!("响应流错误: {msg}"));
            }
            _ => {}
        }
    }

    if strict && !(have_input && final_usage) { return Err("响应流缺完整 usage".into()); }
    Ok(StreamOutcome {
        text: full_text,
        input_tokens,
        output_tokens,
        tool_calls,
        cancelled,
    })
}

/// 纯函数 OpenAI 兼容 SSE 解析器(供 local llama-server 流式回落)
pub fn parse_openai_sse_stream<R: BufRead, F: FnMut(StreamChunk) -> bool>(
    reader: R,
    cancel: &AtomicBool,
    on_chunk: F,
) -> Result<StreamOutcome, String> {
    parse_openai_sse_stream_policy(false, reader, cancel, on_chunk)
}

pub(crate) fn parse_openai_sse_stream_policy<R: BufRead, F: FnMut(StreamChunk) -> bool>(
    strict: bool,
    mut reader: R,
    cancel: &AtomicBool,
    mut on_chunk: F,
) -> Result<StreamOutcome, String> {
    let mut full_text = String::new();
    let mut input_tokens: u64 = 0;
    let mut output_tokens: u64 = 0;
    let mut pending_tools: BTreeMap<usize, (String, String, String)> = BTreeMap::new();
    let mut cancelled = false;
    let mut line = String::new();
    let mut saw_non_empty = false;
    let mut final_usage = false;

    loop {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !saw_non_empty && trimmed.starts_with('{') {
            let mut rest = String::from(trimmed);
            if reader.read_to_string(&mut rest).is_err() && strict { return Err("响应流中断".into()); }
            let v: serde_json::Value = serde_json::from_str(&rest).map_err(|e| format!("响应非 JSON: {e}"))?;
            let content = v["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let tcs: Vec<serde_json::Value> = v["choices"][0]["message"]["tool_calls"]
                .as_array()
                .map(|arr| arr.iter().map(normalize_openai_tool_call).collect())
                .unwrap_or_default();
            let (it, ot) = openai_usage(&v, strict)?;
            let keep = on_chunk(StreamChunk {
                text_delta: content.clone(),
                tool_calls_delta: tcs.clone(),
            });
            return Ok(StreamOutcome {
                text: content,
                input_tokens: it,
                output_tokens: ot,
                tool_calls: tcs,
                cancelled: !keep || cancel.load(Ordering::Relaxed),
            });
        }
        saw_non_empty = true;
        let Some(data) = trimmed.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data == "[DONE]" {
            break;
        }
        if data.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(data) else {
            if strict { return Err("响应流事件截断或损坏".into()); }
            continue;
        };
        if strict {
            // A count applies through its own frame only. Later generated text,
            // tool arguments, or other output require a new complete count.
            let more_output = v["choices"].as_array().is_some_and(|choices| {
                choices.iter().any(|choice| choice["delta"].as_object().is_some_and(|delta| {
                    delta.iter().any(|(key, value)| key != "role" && !value.is_null()
                        && value.as_str() != Some("") && !value.as_array().is_some_and(Vec::is_empty))
                }))
            });
            if more_output { final_usage = false; }
            if !v["usage"].is_null() {
                openai_usage(&v, true)?;
                final_usage = true;
            }
        }
        if let Some(it) = v["usage"]["prompt_tokens"].as_u64() {
            input_tokens = it;
        }
        if let Some(ot) = v["usage"]["completion_tokens"].as_u64() {
            output_tokens = ot;
        }
        let delta = &v["choices"][0]["delta"];
        if let Some(content) = delta["content"].as_str() {
            if !content.is_empty() {
                full_text.push_str(content);
                if !on_chunk(StreamChunk {
                    text_delta: content.to_string(),
                    tool_calls_delta: vec![],
                }) {
                    cancelled = true;
                    break;
                }
            }
        }
        if let Some(tcs) = delta["tool_calls"].as_array() {
            for tc in tcs {
                let idx = tc["index"].as_u64().unwrap_or(0) as usize;
                let entry = pending_tools.entry(idx).or_insert_with(|| (String::new(), String::new(), String::new()));
                if let Some(id) = tc["id"].as_str() {
                    entry.0.push_str(id);
                }
                if let Some(name) = tc["function"]["name"].as_str() {
                    entry.1.push_str(name);
                }
                if let Some(args) = tc["function"]["arguments"].as_str() {
                    entry.2.push_str(args);
                }
            }
        }
    }

    let mut tool_calls = Vec::new();
    for (_, (id, name, args)) in pending_tools {
        let raw_tc = serde_json::json!({
            "id": id,
            "type": "function",
            "function": { "name": name, "arguments": args }
        });
        tool_calls.push(normalize_openai_tool_call(&raw_tc));
    }
    if !cancelled && !tool_calls.is_empty() {
        if !on_chunk(StreamChunk {
            text_delta: String::new(),
            tool_calls_delta: tool_calls.clone(),
        }) {
            cancelled = true;
        }
    }

    if strict && !final_usage { return Err("响应流缺完整 usage".into()); }
    Ok(StreamOutcome {
        text: full_text,
        input_tokens,
        output_tokens,
        tool_calls,
        cancelled,
    })
}

/// 线 2:一次 HTTP 调用的三段超时(规格 §6.2、裁定 P-1)。
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub per_call: Duration,
    pub connect: Option<Duration>,
    pub recv_response: Option<Duration>,
}

impl Timeouts {
    /// 远端:与线 2 之前完全一致(只有整次调用 60 秒)。
    pub const DEFAULT: Timeouts = Timeouts {
        per_call: Duration::from_secs(60),
        connect: None,
        recv_response: None,
    };
    /// 本地流式:连接 2 秒,首字节 5 秒。
    pub const LOCAL_STREAM: Timeouts = Timeouts {
        per_call: Duration::from_secs(60),
        connect: Some(Duration::from_secs(2)),
        recv_response: Some(Duration::from_secs(5)),
    };
    /// 本地非流式:连接 2 秒;首字节沿用 60 秒(llama-server 生成完才发响应头)。
    pub const LOCAL_NONSTREAM: Timeouts = Timeouts {
        per_call: Duration::from_secs(60),
        connect: Some(Duration::from_secs(2)),
        recv_response: Some(Duration::from_secs(60)),
    };
}

fn build_agent_with(t: Timeouts) -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_per_call(Some(t.per_call))
            .timeout_connect(t.connect)
            .timeout_recv_response(t.recv_response)
            .build(),
    )
}

fn build_agent() -> ureq::Agent {
    build_agent_with(Timeouts::DEFAULT)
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
    fn metered_http_does_not_synthesize_zero() {
        use std::io::{Read,Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = crate::config::load_config();
        cfg.local_url = Some(format!("http://{}/v1/chat/completions",listener.local_addr().unwrap()));
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&sock);
            let mut len = 0;
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(),0);
                if line.trim().is_empty() {break;}
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {len=n.trim().parse().unwrap();}
            }
            reader.read_exact(&mut vec![0;len]).unwrap();
            let body = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
            write!(sock,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        });
        let result = call_openai_ext_policy(true,&cfg,"","x",&[],&[],None,30);
        server.join().unwrap();
        assert!(result.is_err(),"{result:?}");
    }
    #[test]
    fn metered_sse_requires_final_usage_even_after_text() {
        let cancel = AtomicBool::new(false);
        let openai = b"data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n";
        let mut seen=false;
        let res = parse_openai_sse_stream_policy(true,&openai[..],&cancel,|_|{seen=true;true});
        assert!(seen && res.is_err(),"{res:?}");
        let anthropic = b"data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":8,\"output_tokens\":0}}}\n";
        assert!(parse_anthropic_sse_stream_policy(true,&anthropic[..],&cancel,|_|true).is_err());
    }

    #[test]
    fn local_call_always_sends_the_local_model_name() {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let t = line.trim_end();
                if t.is_empty() {
                    break;
                }
                if let Some(v) = t.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let mut sock = sock;
            let resp = r#"{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
            let _ = write!(
                sock,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp.len(),
                resp
            );
            String::from_utf8(body).unwrap()
        });
        let cfg = crate::Config {
            provider: crate::Provider::OpenAi,
            upstream_url: "http://127.0.0.1:1/v1/chat/completions".into(),
            api_key: None,
            model: "remote-model".into(),
            probe: false,
            local_url: Some(format!("http://127.0.0.1:{port}/v1/chat/completions")),
            local_model: Some("8b".into()),
            route: crate::route::Route::LocalOnly,
            remote_configured: true,
            embedding_url: None,
            embedding_model: None,
            model_aliased: false,
        };
        let (text, it, ot, _) = call_openai_ext(&cfg, "s", "p", &[], &[], Some("caller-model"), 16).unwrap();
        let body = server.join().unwrap();
        assert_eq!((text.as_str(), it, ot), ("ok", 1, 2));
        assert!(body.contains("\"model\":\"8b\""), "{body}");
        assert!(!body.contains("caller-model") && !body.contains("remote-model"), "{body}");
    }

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

    #[test]
    fn reset_closes_an_open_or_half_open_breaker() {
        // Open:重载后回到 Closed
        let cb = CircuitBreaker::new(2, Duration::from_secs(30));
        cb.record_failure();
        cb.record_failure();
        assert!(!cb.allow(), "2 次失败应熔断");
        cb.reset();
        assert!(cb.allow(), "重载后应回到 Closed");
        cb.record_failure();
        assert!(cb.allow(), "失败计数应清零,1 次失败未达阈值");

        // HalfOpen:重载后同样回到 Closed
        let ho = CircuitBreaker::new(2, Duration::from_millis(10));
        ho.record_failure();
        ho.record_failure();
        std::thread::sleep(Duration::from_millis(20));
        assert!(ho.allow(), "冷却后进入 HalfOpen 放行单次探测");
        assert!(!ho.allow(), "HalfOpen 期间拒绝并发探测");
        ho.reset();
        assert!(ho.allow(), "重载后应回到 Closed");
        ho.record_failure();
        assert!(ho.allow(), "失败计数应清零,1 次失败未达阈值");
    }

    #[test]
    fn anthropic_sse_streams_text_tool_calls_and_usage() {
        let sse = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":42}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hel\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo\"}}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"get_time\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"tz\\\":\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"UTC\\\"}\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":18}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        let cancel = AtomicBool::new(false);
        let mut chunks = Vec::new();
        let out = parse_anthropic_sse_stream(std::io::Cursor::new(sse.as_bytes()), &cancel, |c| {
            chunks.push(c);
            true
        })
        .unwrap();
        assert!(!out.cancelled);
        assert_eq!(out.text, "hello");
        assert_eq!((out.input_tokens, out.output_tokens), (42, 18));
        assert_eq!(out.tool_calls.len(), 1);
        assert_eq!(out.tool_calls[0]["name"], "get_time");
        assert_eq!(out.tool_calls[0]["input"]["tz"], "UTC");
        assert_eq!(chunks.len(), 3);
    }

    #[test]
    fn anthropic_sse_honors_callback_and_atomic_cancel() {
        let sse = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10}}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"part1\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"part2\"}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        );
        // 回调返回 false 立即中止
        let cancel = AtomicBool::new(false);
        let mut seen = Vec::new();
        let out = parse_anthropic_sse_stream(std::io::Cursor::new(sse.as_bytes()), &cancel, |c| {
            seen.push(c.text_delta);
            false
        })
        .unwrap();
        assert!(out.cancelled);
        assert_eq!(seen, vec!["part1"]);
        assert_eq!(out.text, "part1");

        // 外部 AtomicBool 预取消:零 chunk 立即返回
        let pre_cancel = AtomicBool::new(true);
        let mut called = 0;
        let out2 = parse_anthropic_sse_stream(std::io::Cursor::new(sse.as_bytes()), &pre_cancel, |_| {
            called += 1;
            true
        })
        .unwrap();
        assert!(out2.cancelled);
        assert_eq!(called, 0);
    }

    #[test]
    fn early_usage_is_not_a_fallback_after_corrupt_or_out_of_order_events() {
        let cancel = AtomicBool::new(false);
        let partial = concat!(
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":0}}\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"cut-off",
        );
        assert!(parse_openai_sse_stream_policy(true, partial.as_bytes(), &cancel, |_| true).is_err());
        let late = concat!(
            "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":8}}}\n",
            "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1}}\n",
            "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"late\"}}\n",
        );
        assert!(parse_anthropic_sse_stream_policy(true,late.as_bytes(),&cancel,|_|true).is_err());
    }

    #[test]
    fn early_usage_must_cover_the_last_text_or_tool_delta() {
        let early = "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\"}}],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":0}}\n";
        let cancel = AtomicBool::new(false);
        for delta in [
            r#"{"content":"x"}"#,
            r#"{"tool_calls":[{"index":0,"function":{"name":"read"}}]}"#,
            r#"{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}"#,
        ] {
            let partial = format!("{early}data: {{\"choices\":[{{\"delta\":{delta}}}]}}\n");
            for end in ["", "data: [DONE]\n"] {
                let sse = format!("{partial}{end}");
                let mut seen = false;
                let result = parse_openai_sse_stream_policy(true, sse.as_bytes(), &cancel, |_| { seen = true; true });
                assert!(seen && result.is_err(), "{result:?}");
                assert!(parse_openai_sse_stream(sse.as_bytes(), &cancel, |_|true).is_ok());
            }
            let sse = format!("{partial}data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":8,\"completion_tokens\":3}}}}\ndata: [DONE]\n");
            let out = parse_openai_sse_stream_policy(true,sse.as_bytes(),&cancel,|_|true).unwrap();
            assert_eq!((out.input_tokens,out.output_tokens),(8,3));
        }
        let inline = "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":1}}\n";
        assert_eq!(parse_openai_sse_stream_policy(true,inline.as_bytes(),&cancel,|_|true).unwrap().output_tokens,1);
    }

    #[test]
    fn openai_sse_streams_deltas_and_usage() {
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"foo\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"bar\"}}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\n",
            "data: [DONE]\n\n",
        );
        let cancel = AtomicBool::new(false);
        let mut parts = Vec::new();
        let out = parse_openai_sse_stream(std::io::Cursor::new(sse.as_bytes()), &cancel, |c| {
            parts.push(c.text_delta);
            true
        })
        .unwrap();
        assert!(!out.cancelled);
        assert_eq!(parts, vec!["foo", "bar"]);
        assert_eq!(out.text, "foobar");
        assert_eq!((out.input_tokens, out.output_tokens), (7, 3));
    }

    #[test]
    fn openai_translation_normalizes_tools_messages_and_sse_tool_calls() {
        let tools = vec![serde_json::json!({
            "name": "read_file",
            "description": "read workspace file",
            "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}
        })];
        let oai_tools = to_openai_tools(&tools);
        assert_eq!(oai_tools[0]["type"], "function");
        assert_eq!(oai_tools[0]["function"]["name"], "read_file");
        assert_eq!(oai_tools[0]["function"]["parameters"]["type"], "object");

        let msgs = vec![
            abi::LlmMessage { role: "user".into(), content: serde_json::json!("check a.txt") },
            abi::LlmMessage {
                role: "assistant".into(),
                content: serde_json::json!([
                    {"type": "text", "text": "reading"},
                    {"type": "tool_use", "id": "call_1", "name": "read_file", "input": {"path": "a.txt"}}
                ]),
            },
            abi::LlmMessage {
                role: "user".into(),
                content: serde_json::json!([
                    {"type": "tool_result", "tool_use_id": "call_1", "content": "hello"}
                ]),
            },
        ];
        let oai_msgs = to_openai_messages("sys", "", &msgs);
        assert_eq!(oai_msgs.len(), 4);
        assert_eq!(oai_msgs[2]["role"], "assistant");
        assert_eq!(oai_msgs[2]["tool_calls"][0]["function"]["name"], "read_file");
        assert_eq!(oai_msgs[3]["role"], "tool");
        assert_eq!(oai_msgs[3]["tool_call_id"], "call_1");

        // OpenAI SSE tool_calls 归一化为 canonical tool_use
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_2\",\"function\":{\"name\":\"write_file\",\"arguments\":\"{\\\"path\\\":\\\"b.txt\\\"\"}}]}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\",\\\"content\\\":\\\"ok\\\"}\"}}]}}]}\n\n",
            "data: [DONE]\n\n",
        );
        let cancel = AtomicBool::new(false);
        let out = parse_openai_sse_stream(std::io::Cursor::new(sse.as_bytes()), &cancel, |_| true).unwrap();
        assert_eq!(out.tool_calls.len(), 1);
        assert_eq!(out.tool_calls[0]["type"], "tool_use");
        assert_eq!(out.tool_calls[0]["id"], "call_2");
        assert_eq!(out.tool_calls[0]["name"], "write_file");
        assert_eq!(out.tool_calls[0]["input"]["path"], "b.txt");
        assert_eq!(out.tool_calls[0]["input"]["content"], "ok");
    }
}
