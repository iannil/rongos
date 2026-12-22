fn main() -> std::io::Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("rongos-agentd {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let cgroup_enabled = match std::env::var("RONGOS_CGROUP").ok().as_deref() {
        Some("off") | Some("0") => false,
        Some("on") | Some("1") => true,
        _ => std::env::var("RONGOS_DISABLE_CGROUP")
            .map(|v| v != "1")
            .unwrap_or_else(|_| agentd::cgroup::available()),
    };
    let proc_dir = std::env::var("RONGOS_PROC_DIR").unwrap_or_else(|_| "/proc/fs/agents".into());
    let sock = std::path::PathBuf::from(abi::sock_path());
    agentd::serve(&sock, std::path::Path::new(&proc_dir), cgroup_enabled)
}
