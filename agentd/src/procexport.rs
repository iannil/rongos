//! /proc/fs/agents 导出(M1 + M8 并发原子化):
//! 绝不 remove_dir_all(proc_dir)——高并发下整目录删除会导致 gateway SO_PEERCRED
//! 反查读空误拒合法 agent! 改为每文件唯一 tmp + rename 原子更新,仅清理已离表的旧 aid 文件。

use abi::AgentInfo;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static SYNC_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn sync(proc_dir: &Path, agents: &[AgentInfo]) {
    sync_registered(proc_dir, agents, |_| true);
}

pub(crate) fn sync_registered(proc_dir: &Path, agents: &[AgentInfo], registered: impl Fn(abi::Aid) -> bool) {
    let _ = std::fs::create_dir_all(proc_dir);
    let mut live: HashSet<String> = HashSet::with_capacity(agents.len());
    for a in agents {
        let name = a.aid.to_string();
        live.insert(name.clone());
        let state_s = a.state.to_string();
        let mut text = format!(
            "aid={}\nparent={}\nname={}\nstate={}\npid={}\nquota=(cpu_ms={},mem_bytes={},wall_ms={},tokens={})\n",
            a.aid, a.parent, a.name, state_s,
            a.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into()),
            a.quota.cpu_ms, a.quota.mem_bytes, a.quota.wall_ms, a.quota.tokens,
        );
        // Process ownership remains visible for management denials. This
        // separate restriction comes from agentd, never from caller labels.
        if !registered(a.aid) {
            text.push_str("gateway=offline\n");
        }
        for (k, v) in &a.labels {
            text.push_str(&format!("label.{k}={v}\n"));
        }
        let seq = SYNC_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = proc_dir.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
        if std::fs::write(&tmp, text).is_ok() {
            if std::fs::rename(&tmp, proc_dir.join(&name)).is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
        }
    }
    // 仅删除不在当前活跃快照中的旧数字 aid 文件(不触碰 .tmp 文件)
    if let Ok(rd) = std::fs::read_dir(proc_dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.starts_with('.') {
                continue;
            }
            if s.chars().all(|c| c.is_ascii_digit()) && !live.contains(s.as_ref()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::AgentInfo;

    #[test]
    fn procexport_suspended_labels_match_display() {
        let dir = std::env::temp_dir().join(format!("procexp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |aid, state| AgentInfo {
            aid, parent: 0, name: "x".into(), state,
            quota: abi::Quota::default(), pid: None, exit: None,
            labels: std::collections::BTreeMap::new(),
        };
        sync(&dir, &[mk(1, abi::AgentState::Suspended { deep: true }), mk(2, abi::AgentState::Running)]);
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED deep=1"));
        assert!(dir.join("2").exists());
        // 移除 aid=2 后仅删 2,1 保持更新
        sync(&dir, &[mk(1, abi::AgentState::Suspended { deep: false })]);
        assert!(std::fs::read_to_string(dir.join("1")).unwrap().contains("state=SUSPENDED\n"));
        assert!(!dir.join("2").exists(), "离表旧文件必须被清理");
        std::fs::remove_dir_all(&dir).ok();
    }
}
