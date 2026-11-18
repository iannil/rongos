//! /proc/fs/agents 导出:每次表变更后全量重写(先清后写,同 tmpfs 上足够原子)。

use crate::table::Table;
use std::path::Path;

pub fn sync(proc_dir: &Path, t: &Table) {
    if proc_dir.exists() {
        let _ = std::fs::remove_dir_all(proc_dir);
    }
    let _ = std::fs::create_dir_all(proc_dir);
    for a in t.agents.values() {
        let text = format!(
            "aid={}\nparent={}\nname={}\nstate={:?}\npid={}\nquota=(cpu_ms={},mem_bytes={},wall_ms={})\n",
            a.aid,
            a.parent,
            a.name,
            a.state,
            a.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into()),
            a.quota.cpu_ms,
            a.quota.mem_bytes,
            a.quota.wall_ms,
        );
        let _ = std::fs::write(proc_dir.join(a.aid.to_string()), text);
    }
}
