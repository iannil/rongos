//! gateway bin:env 装配(init.sh 注入;spec M3b §3.2)
use gateway::Config;
use std::path::Path;

fn main() {
    let upstream_url = std::env::var("RONGOS_LLM_UPSTREAM")
        .unwrap_or_else(|_| "https://api.anthropic.com/v1/messages".into());
    let api_key = std::env::var("RONGOS_ANTHROPIC_KEY").ok().filter(|s| !s.is_empty());
    let model = std::env::var("RONGOS_LLM_MODEL").unwrap_or_else(|_| "claude-sonnet-5-5".into());
    let probe = std::env::var("RONGOS_LLM_PROBE").ok().as_deref() == Some("1");
    // M5:local 第三上游(env 键即回落开关;init.sh 仅在 rongos_fallback_local=1 时注入)
    let local_url = std::env::var("RONGOS_LLM_LOCAL_UPSTREAM").ok().filter(|s| !s.is_empty());
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let cfg = Config { upstream_url, api_key, model, probe, local_url };
    if let Err(e) = gateway::run(
        Path::new(&abi::gateway_sock_path()),
        Path::new(&proc_dir),
        Path::new(gateway::ledger::LEDGER_PATH),
        cfg,
    ) {
        eprintln!("gateway: {e}");
        std::process::exit(1);
    }
}
