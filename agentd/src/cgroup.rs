//! cgroup v2 配额落地。cgroup 根不可用或被禁用时进入降级模式(仅本地测试;镜像内恒可用)。

use abi::{Aid, Quota};
use std::path::{Path, PathBuf};

pub const CGROUP_BASE: &str = "/sys/fs/cgroup";

/// cpu.max 采用 100ms 周期:quota_us = cpu_ms × 100。cpu_ms=50 → "5000 100000"(5% 带宽;cpu_ms=500 才是半数)。
pub fn cpu_max_line(cpu_ms: u32) -> String {
    format!("{} 100000", cpu_ms as u64 * 100)
}

pub fn available() -> bool {
    Path::new(CGROUP_BASE).join("cgroup.controllers").exists()
}

pub fn create(aid: Aid, q: &Quota) -> std::io::Result<PathBuf> {
    let dir = Path::new(CGROUP_BASE).join("agents").join(aid.to_string());
    std::fs::create_dir_all(&dir)?;
    if let Err(e) = std::fs::write(dir.join("cpu.max"), cpu_max_line(q.cpu_ms))
        .and_then(|_| std::fs::write(dir.join("memory.max"), q.mem_bytes.to_string()))
    {
        // 回滚半成品:失败路径不得留目录(否则 do_spawn 拿不到路径,泄漏 cgroup)
        let _ = std::fs::remove_dir(&dir);
        return Err(e);
    }
    Ok(dir)
}

/// 把进程挪进 cgroup(spawn 后立刻调用;此前有极短窗口不受限,v0 接受)
pub fn attach(dir: &Path, pid: u32) {
    let _ = std::fs::write(dir.join("cgroup.procs"), pid.to_string());
}

/// 回收 cgroup(进程退出后才可成功)
pub fn destroy(dir: &Path) {
    let _ = std::fs::remove_dir(dir);
}

/// 从 memory.events 判断是否发生 oom_kill
pub fn oom_killed(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("memory.events"))
        .map(|t| t.lines().any(|l| l.starts_with("oom_kill ") && !l.ends_with(" 0")))
        .unwrap_or(false)
}
