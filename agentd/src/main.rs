fn main() -> std::io::Result<()> {
    let cgroup_enabled = std::env::var("RONGOS_DISABLE_CGROUP").map(|v| v != "1").unwrap_or(true);
    agentd::serve(
        std::path::Path::new(&abi::sock_path()),
        std::path::Path::new("/proc/fs/agents"),
        cgroup_enabled,
    )
}
