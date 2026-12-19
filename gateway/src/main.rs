//! gateway bin:配置装配交给 gateway::config(线 2:env 文件 + 四条路由;spec M3b + M12 + 线 2 §6.1)
use std::path::Path;

fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-gateway {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let cfg = gateway::config::load_config();
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let ledger_path = std::env::var("RONGOS_LEDGER_PATH")
        .unwrap_or_else(|_| gateway::ledger::LEDGER_PATH.into());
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
