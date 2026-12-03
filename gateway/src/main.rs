//! gateway bin:env 装配(init.sh / systemd 注入;spec M3b + M12 通用 OpenAI/Anthropic 双协议)
use gateway::{Config, Provider};
use std::path::Path;

fn read_key_file(env_name: &str) -> Option<String> {
    std::env::var(env_name)
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-gateway {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let provider = std::env::var("RONGOS_LLM_PROVIDER")
        .map(|s| Provider::from_env_str(&s))
        .unwrap_or(Provider::Anthropic);
    let default_upstream = match provider {
        Provider::Anthropic => "https://api.anthropic.com/v1/messages",
        Provider::OpenAi => "https://api.openai.com/v1/chat/completions",
    };
    let default_model = match provider {
        Provider::Anthropic => "claude-sonnet-5-5",
        Provider::OpenAi => "deepseek-chat",
    };
    let upstream_url = std::env::var("RONGOS_LLM_UPSTREAM")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_upstream.into());
    // M7/M12:优先从外部密钥文件读取(RONGOS_LLM_KEY_FILE → RONGOS_ANTHROPIC_KEY_FILE),
    // 未设时回退环境变量兼容旧通路
    let api_key = read_key_file("RONGOS_LLM_KEY_FILE")
        .or_else(|| read_key_file("RONGOS_ANTHROPIC_KEY_FILE"))
        .or_else(|| std::env::var("RONGOS_LLM_API_KEY").ok().filter(|s| !s.is_empty()))
        .or_else(|| std::env::var("RONGOS_ANTHROPIC_KEY").ok().filter(|s| !s.is_empty()));
    let model = std::env::var("RONGOS_LLM_MODEL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_model.into());
    let probe = std::env::var("RONGOS_LLM_PROBE").ok().as_deref() == Some("1");
    // M5:local 第三上游(env 键即回落开关;init.sh 仅在 rongos_fallback_local=1 时注入)
    let local_url = std::env::var("RONGOS_LLM_LOCAL_UPSTREAM").ok().filter(|s| !s.is_empty());
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let ledger_path = std::env::var("RONGOS_LEDGER_PATH")
        .unwrap_or_else(|_| gateway::ledger::LEDGER_PATH.into());
    let cfg = Config { provider, upstream_url, api_key, model, probe, local_url };
    if let Err(e) = gateway::run(
        Path::new(&abi::gateway_sock_path()),
        Path::new(&proc_dir),
        Path::new(&ledger_path),
        cfg,
    ) {
        eprintln!("gateway: {e}");
        std::process::exit(1);
    }
}
