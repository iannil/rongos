//! agentd:agent 的内核(参考实现)。UDS 服务 + 表 + 生命周期执行。

pub mod auth;
pub mod cgroup;
pub mod checkpoint;
pub mod control_action;
pub mod control_scope;
pub mod manifest;
pub mod procexport;
pub mod runtime;
pub mod sandbox;
pub mod scoped;
pub mod spawn;
pub mod state;
pub mod table;
pub mod telemetry;

use std::io::Result;
use std::time::Duration;

/// 阻塞服务。cgroup_enabled=false 为本地测试降级模式(无配额强制)。
pub fn serve(sock: &std::path::Path, proc_dir: &std::path::Path, cgroup_enabled: bool) -> Result<()> {
    serve_with_suspend_timeout(sock, proc_dir, cgroup_enabled, Duration::from_secs(5))
}

/// M3a:suspend_timeout 可注入(集成测试注入短超时验降级;生产 5s,spec §3.2)
pub fn serve_with_suspend_timeout(
    sock: &std::path::Path,
    proc_dir: &std::path::Path,
    cgroup_enabled: bool,
    suspend_timeout: Duration,
) -> Result<()> {
    server::run(sock, proc_dir, cgroup_enabled, suspend_timeout)
}

mod server;
