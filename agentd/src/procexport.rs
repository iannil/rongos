//! /proc/fs/agents 导出:表变更后基于锁外快照全量重写(先清后写,同 tmpfs 上足够原子)。

use abi::AgentInfo;
use std::path::Path;

pub fn sync(proc_dir: &Path, agents: &[AgentInfo]) {
    if proc_dir.exists() {
        let _ = std::fs::remove_dir_all(proc_dir);
    }
    let _ = std::fs::create_dir_all(proc_dir);
    for a in agents {
        // M3b polish:经 abi Display 单一事实源(agsh 同源),措辞漂移结构上不可能
        let state_s = a.state.to_string();
        let text = format!(
            "aid={}\nparent={}\nname={}\nstate={}\npid={}\nquota=(cpu_ms={},mem_bytes={},wall_ms={},tokens={})\n",
            a.aid, a.parent, a.name, state_s,
            a.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into()),
            a.quota.cpu_ms, a.quota.mem_bytes, a.quota.wall_ms, a.quota.tokens,
        );
        let _ = std::fs::write(proc_dir.join(a.aid.to_string()), text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::AgentInfo;

    #[test]
    fn procexport_suspended_labels_match_display() {
        // M3a Task 6 Minor-①:procexport 侧 SUSPENDED 两臂此前零测试锁定
        let dir = std::env::temp_dir().join(format!("procexp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |state| AgentInfo {
            aid: 1, parent: 0, name: "x".into(), state,
            quota: abi::Quota::default(), pid: None, exit: None,
        };
        sync(&dir, &[mk(abi::AgentState::Suspended { deep: true })]);
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED deep=1"));
        sync(&dir, &[mk(abi::AgentState::Suspended { deep: false })]);
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED\n"));
        std::fs::remove_dir_all(&dir).ok();
    }
}
