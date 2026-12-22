use std::io::Write;

fn main() -> std::io::Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-agentd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let cgroup_enabled = match std::env::var("RONGOS_CGROUP").ok().as_deref() {
        Some("off") | Some("0") => false,
        Some("on") | Some("1") => true,
        _ => std::env::var("RONGOS_DISABLE_CGROUP").map(|v| v != "1").unwrap_or_else(|_| agentd::cgroup::available()),
    };
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let config_path = std::env::var_os("RONGOS_SCOPED_CONFIG");
    match agentd::scoped::config::preflight(config_path.as_deref()) {
        Ok(None) => {}
        Ok(Some(_)) => {
            let _ = writeln!(std::io::stderr(), "agentd: scoped: listener unavailable");
        }
        Err(reason) => {
            let _ = writeln!(std::io::stderr(), "agentd: scoped: {reason}");
        }
    }
    agentd::serve(
        std::path::Path::new(&abi::sock_path()),
        std::path::Path::new(&proc_dir),
        cgroup_enabled,
    )
}
