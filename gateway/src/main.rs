//! gateway bin:env 装配(init.sh 注入;spec M3b §3.2)
use gateway::Config;
use std::path::Path;

fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-gateway {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let upstream_url = std::env::var("RONGOS_LLM_UPSTREAM")
        .unwrap_or_else(|_| "https://api.anthropic.com/v1/messages".into());
    // M7:优先从外部密钥文件(RONGOS_ANTHROPIC_KEY_FILE,如 tmpfs /run/secrets/anthropic_key)读取,
    // 避免密钥明文留在进程环境变量或 initramfs 中;未设时回退 RONGOS_ANTHROPIC_KEY 兼容旧通路
    let api_key = std::env::var("RONGOS_ANTHROPIC_KEY_FILE")
        .ok()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("RONGOS_ANTHROPIC_KEY").ok().filter(|s| !s.is_empty()));
    let model = std::env::var("RONGOS_LLM_MODEL").unwrap_or_else(|_| "claude-sonnet-5-5".into());
    let probe = std::env::var("RONGOS_LLM_PROBE").ok().as_deref() == Some("1");
    // M5:local 第三上游(env 键即回落开关;init.sh 仅在 rongos_fallback_local=1 时注入)
    let local_url = std::env::var("RONGOS_LLM_LOCAL_UPSTREAM").ok().filter(|s| !s.is_empty());
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let ledger_path = std::env::var("RONGOS_LEDGER_PATH")
        .unwrap_or_else(|_| gateway::ledger::LEDGER_PATH.into());
    let cfg = Config { upstream_url, api_key, model, probe, local_url };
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
