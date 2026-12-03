//! gateway:LLM 推理网关(UDS,按 aid 记账;spec M3b + M6 并发/WAL/熔断)。
//! 与 agentd 平级:agentd 仅 Register/Unregister fire-and-forget;agent 经
//! librongos::llm_call 连入。M6 升级为有界并发连接池 + 上游熔断器。

pub mod cred;
pub mod ledger;
pub mod telemetry;
pub mod upstream;

use abi::{read_msg, write_msg, GatewayRequest};
use std::io::Result;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};

/// 最大并发在途连接数(防恶意连接风暴耗尽线程)
const MAX_CONCURRENT_CONNS: usize = 64;

/// M12:主上游模型协议类型(Anthropic Messages 或 OpenAI 兼容 Chat Completions: DeepSeek/Qwen/OpenRouter/Ollama/vLLM)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
}

impl Provider {
    pub fn from_env_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai-compat" | "deepseek" | "qwen" | "dashscope" | "openrouter" | "ollama" | "vllm" => {
                Self::OpenAi
            }
            _ => Self::Anthropic,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub provider: Provider,
    pub upstream_url: String,
    pub api_key: Option<String>,
    pub model: String,
    /// 探针自检:启动即无凭据外发一次,401/403=链路通,打印后退出(spec §3.7)
    pub probe: bool,
    /// M5:local 第三上游(OpenAI 兼容;Some 才启用回落——显式 opt-in,spec §3.2)
    pub local_url: Option<String>,
}

struct ConnPermit {
    sem: Arc<(Mutex<usize>, Condvar)>,
}

impl ConnPermit {
    fn acquire(sem: Arc<(Mutex<usize>, Condvar)>) -> Self {
        let (lock, cv) = &*sem;
        let mut active = lock.lock().unwrap();
        while *active >= MAX_CONCURRENT_CONNS {
            active = cv.wait(active).unwrap();
        }
        *active += 1;
        drop(active);
        Self { sem }
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.sem;
        let mut active = lock.lock().unwrap();
        *active = active.saturating_sub(1);
        cv.notify_one();
    }
}

pub fn run(sock_path: &Path, proc_dir: &Path, ledger_path: &Path, cfg: Config) -> Result<()> {
    // 探针在 bind 之前:探针进程退出后 watch 循环会再拉起,不留半开 socket
    if cfg.probe {
        // fix-now I-2:探针=无凭据是不变式,须强制剥离
        std::process::exit(upstream::probe(&Config { api_key: None, ..cfg }));
    }
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    // M10:允许非 root 托管 agent 连接 gateway UDS(身份由 SO_PEERCRED 严格校验)
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));
    }
    if cfg.upstream_url.starts_with("https://") && cfg.api_key.is_none() {
        eprintln!("gateway: 未配置上游 API Key(RONGOS_LLM_KEY_FILE/RONGOS_ANTHROPIC_KEY_FILE),远端 LLM 调用将以 401 诚实失败");
    }
    println!(
        "gateway ready (provider={:?}, upstream={}, model={}, max_conns={MAX_CONCURRENT_CONNS})",
        cfg.provider, cfg.upstream_url, cfg.model
    );

    let ledger = Arc::new(Mutex::new(ledger::load(ledger_path)));
    let streams = Arc::new(ledger::StreamRegistry::default());
    let breaker = Arc::new(upstream::CircuitBreaker::default_production());
    let metrics = Arc::new(telemetry::GatewayMetrics::default());
    let audit = Arc::new(telemetry::AuditLogger::from_env());
    if let Ok(addr) = std::env::var("RONGOS_GATEWAY_METRICS_ADDR") {
        if !addr.is_empty() {
            telemetry::spawn_http_server(addr, metrics.clone());
        }
    }
    let daemon_uid = unsafe { libc::geteuid() };
    let sem = Arc::new((Mutex::new(0usize), Condvar::new()));
    let proc_dir = proc_dir.to_path_buf();
    let ledger_path = ledger_path.to_path_buf();
    let cfg = Arc::new(cfg);

    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let permit = ConnPermit::acquire(sem.clone());
        let ledger = ledger.clone();
        let streams = streams.clone();
        let breaker = breaker.clone();
        let metrics = metrics.clone();
        let audit = audit.clone();
        let proc_dir = proc_dir.clone();
        let ledger_path = ledger_path.clone();
        let cfg = cfg.clone();

        std::thread::spawn(move || {
            let _permit = permit;
            let peer_cred = cred::peer_cred(&s);
            let peer_pid = peer_cred.map(|(pid, _)| pid);
            let Ok(req) = read_msg::<GatewayRequest>(&mut s) else { return };
            eprintln!("gateway: {req:?}");
            use std::sync::atomic::Ordering::Relaxed;
            match req {
                GatewayRequest::Cancel { aid, request_id } => {
                    let resp = ledger::handle_cancel(&streams, &proc_dir, peer_cred, daemon_uid, aid, request_id);
                    if matches!(resp, abi::GatewayResponse::Err { code, .. } if code == abi::EPERM) {
                        metrics.auth_denied.fetch_add(1, Relaxed);
                    }
                    let _ = write_msg(&mut s, &resp);
                }
                GatewayRequest::LlmStream { aid, request_id, system, prompt, max_tokens, messages, tools, model } => {
                    let up = |c: &Config, sys: &str, pr: &str, ms: &[abi::LlmMessage], ts: &[serde_json::Value], mo: Option<&str>, mt: u32, cancel: &std::sync::atomic::AtomicBool, cb: &mut dyn FnMut(upstream::StreamChunk) -> bool| {
                        upstream::call_primary_stream(c, sys, pr, ms, ts, mo, mt, cancel, |ch| cb(ch))
                    };
                    let loc = |c: &Config, sys: &str, pr: &str, ms: &[abi::LlmMessage], ts: &[serde_json::Value], mo: Option<&str>, mt: u32, cancel: &std::sync::atomic::AtomicBool, cb: &mut dyn FnMut(upstream::StreamChunk) -> bool| {
                        upstream::call_openai_stream(c, sys, pr, ms, ts, mo, mt, cancel, |ch| cb(ch))
                    };
                    let (resp, used_local) = ledger::handle_stream(
                        &ledger,
                        &streams,
                        &proc_dir,
                        peer_pid,
                        &ledger_path,
                        &cfg,
                        &breaker,
                        up,
                        loc,
                        |chunk| {
                            write_msg(
                                &mut s,
                                &abi::GatewayResponse::LlmChunk {
                                    text_delta: chunk.text_delta,
                                    tool_calls_delta: chunk.tool_calls_delta,
                                },
                            )
                            .is_ok()
                        },
                        aid,
                        request_id,
                        &system,
                        &prompt,
                        &messages,
                        &tools,
                        model.as_deref(),
                        max_tokens,
                        1,
                    );
                    if used_local {
                        metrics.fallback_local.fetch_add(1, Relaxed);
                    }
                    match &resp {
                        abi::GatewayResponse::LlmDone { input_tokens, output_tokens, cancelled: false, .. } => {
                            metrics.llm_calls.fetch_add(1, Relaxed);
                            metrics.llm_stream_calls.fetch_add(1, Relaxed);
                            metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                            metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "ok", *input_tokens, *output_tokens);
                            }
                        }
                        abi::GatewayResponse::LlmDone { input_tokens, output_tokens, cancelled: true, .. } => {
                            metrics.llm_cancelled.fetch_add(1, Relaxed);
                            metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                            metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "cancelled", *input_tokens, *output_tokens);
                            }
                        }
                        abi::GatewayResponse::Err { code, .. } if *code == abi::EAGAIN => {
                            metrics.quota_denied.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "quota_denied", 0, 0);
                            }
                        }
                        abi::GatewayResponse::Err { code, .. } if *code == abi::EPERM => {
                            metrics.auth_denied.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "auth_denied", 0, 0);
                            }
                        }
                        abi::GatewayResponse::Err { .. } => {
                            metrics.llm_errors.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "error", 0, 0);
                            }
                        }
                        _ => {}
                    }
                    let _ = write_msg(&mut s, &resp);
                }
                other => {
                    let req_aid = match &other {
                        GatewayRequest::LlmCall { aid, .. }
                        | GatewayRequest::Register { aid, .. }
                        | GatewayRequest::Unregister { aid } => *aid,
                        _ => 0,
                    };
                    let is_llm = matches!(other, GatewayRequest::LlmCall { .. });
                    let resp = ledger::handle_concurrent_ext(
                        &ledger,
                        &proc_dir,
                        peer_pid,
                        &ledger_path,
                        &cfg,
                        &breaker,
                        &upstream::call_primary_ext,
                        &upstream::call_openai_ext,
                        other,
                        1,
                    );
                    if is_llm {
                        match &resp {
                            abi::GatewayResponse::LlmResult { input_tokens, output_tokens, .. } => {
                                metrics.llm_calls.fetch_add(1, Relaxed);
                                metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                                metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "ok", *input_tokens, *output_tokens);
                                }
                            }
                            abi::GatewayResponse::Err { code, .. } if *code == abi::EAGAIN => {
                                metrics.quota_denied.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "quota_denied", 0, 0);
                                }
                            }
                            abi::GatewayResponse::Err { code, .. } if *code == abi::EPERM => {
                                metrics.auth_denied.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "auth_denied", 0, 0);
                                }
                            }
                            abi::GatewayResponse::Err { .. } => {
                                metrics.llm_errors.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "error", 0, 0);
                                }
                            }
                            _ => {}
                        }
                    }
                    let _ = write_msg(&mut s, &resp);
                }
            }
        });
    }
    Ok(())
}
