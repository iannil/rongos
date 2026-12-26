//! gateway bin:配置装配交给 gateway::config(线 2:env 文件 + 四条路由;spec M3b + M12 + 线 2 §6.1)
use std::path::Path;

fn main() {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-gateway {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let ledger_path =
        std::env::var("RONGOS_LEDGER_PATH").unwrap_or_else(|_| gateway::ledger::LEDGER_PATH.into());
    if std::env::args().nth(1).as_deref() == Some("--init-usage") {
        if let Err(e) = gateway::usage::initialize(Path::new(&ledger_path)) {
            eprintln!("gateway: {e}");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().nth(1).as_deref() == Some("--resolve-usage") {
        let args: Vec<_> = std::env::args().skip(2).collect();
        let parsed = (|| {
            let [period, epoch, aid, instance, ticket, tokens] = args.as_slice() else {
                return None;
            };
            Some(gateway::usage::Resolution {
                period: period.clone(),
                epoch: epoch.parse().ok()?,
                aid: aid.parse().ok()?,
                instance: instance.parse().ok()?,
                ticket: ticket.parse().ok()?,
                actual_tokens: tokens.parse().ok()?,
            })
        })();
        let Some(request) = parsed else {
            eprintln!("gateway --resolve-usage PERIOD EPOCH AID INSTANCE TICKET ACTUAL_TOKENS");
            std::process::exit(2);
        };
        if let Err(e) = gateway::usage::resolve_offline(Path::new(&ledger_path), &request) {
            eprintln!("gateway: reconciliation not confirmed: {e}");
            std::process::exit(1);
        }
        return;
    }
    let cfg = gateway::config::load_config();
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
