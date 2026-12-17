//! 运行时表持久化与崩溃接管(M6):
//! agentd 在同一次启动内崩溃重启时,借助 runtime.json 原子快照重新接管仍在运行的
//! agent 进程及其 cgroup,避免崩溃后活体 agent 失管。

use abi::{Aid, AgentState, MountSpec, Quota};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEntry {
    pub aid: Aid,
    pub parent: Aid,
    pub name: String,
    pub state: AgentState,
    pub quota: Quota,
    pub pid: u32,
    pub cgroup: Option<String>,
    pub args: Vec<String>,
    pub bundle_path: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub ro_mounts: Vec<MountSpec>,
}

#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeSnapshot {
    pub next_aid: Aid,
    pub entries: Vec<RuntimeEntry>,
}

/// 运行时快照路径:与 proc_dir 同父目录(生产为 /proc/fs/agentd-runtime.json,
/// 位于 tmpfs 上:同 boot 内 agentd 崩溃不丢失,整机重启自然清空;
/// 且位于 proc_dir 外,不被 procexport::sync 的 remove_dir_all 清掉)。
pub fn runtime_path_for(proc_dir: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("RONGOS_RUNTIME_STATE") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    proc_dir.with_file_name("agentd-runtime.json")
}

/// 原子落盘运行时快照(tmp + rename)
pub fn save_runtime(path: &Path, snap: &RuntimeSnapshot) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_json::to_vec(snap).map_err(std::io::Error::other)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.flush()?;
    }
    std::fs::rename(&tmp, path)
}

/// 读取运行时快照:缺失或损坏均降级为空快照(不阻断 agentd 启动)
pub fn load_runtime(path: &Path) -> RuntimeSnapshot {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => RuntimeSnapshot::default(),
    }
}

/// 判断给定 PID 是否仍为存活的非僵尸进程
pub fn pid_alive(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as i32, 0) };
    let exists = rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    if !exists {
        return false;
    }
    // Linux /proc/<pid>/stat:若状态为 'Z'(zombie)视为已终止
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(rparen) = stat.rfind(')') {
            let state = stat[rparen + 1..].trim_start().chars().next();
            if matches!(state, Some('Z') | Some('X')) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_snapshot_atomic_roundtrip_and_corrupt_tolerance() {
        let dir = std::env::temp_dir().join(format!("rongos-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agentd-runtime.json");

        let snap = RuntimeSnapshot {
            next_aid: 5,
            entries: vec![RuntimeEntry {
                aid: 2,
                parent: 0,
                name: "counter".into(),
                state: AgentState::Running,
                quota: Quota::default(),
                pid: std::process::id(),
                cgroup: Some("/sys/fs/cgroup/agents/2".into()),
                args: vec!["--fast".into()],
                bundle_path: "/agents/counter".into(),
                privileged: false,
                labels: BTreeMap::new(),
                ro_mounts: vec![],
            }],
        };
        save_runtime(&path, &snap).unwrap();
        assert_eq!(load_runtime(&path), snap);

        // 损坏容忍
        std::fs::write(&path, "not-json!!!").unwrap();
        assert_eq!(load_runtime(&path), RuntimeSnapshot::default());

        // 当前进程自身应判活,不可能的极大 PID 应判死
        assert!(pid_alive(std::process::id()));
        assert!(!pid_alive(999_999_999));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
