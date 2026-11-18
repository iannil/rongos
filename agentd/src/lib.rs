//! agentd:agent 的内核(参考实现)。UDS 服务 + 表 + 生命周期执行。

pub mod cgroup;
pub mod checkpoint;
pub mod manifest;
pub mod procexport;
pub mod spawn;
pub mod state;
pub mod table;

use std::io::Result;

/// 阻塞服务。cgroup_enabled=false 为本地测试降级模式(无配额强制)。
pub fn serve(sock: &std::path::Path, proc_dir: &std::path::Path, cgroup_enabled: bool) -> Result<()> {
    server::run(sock, proc_dir, cgroup_enabled)
}

mod server;
