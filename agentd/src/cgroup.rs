//! cgroup v2 配额落地(cpu.max / memory.max / pids.max)。
//! cgroup 根不可用或被禁用时进入降级模式(仅本地测试;镜像内恒可用)。

use abi::{Aid, Quota};
use std::path::{Path, PathBuf};

pub const CGROUP_BASE: &str = "/sys/fs/cgroup";

/// cpu.max 采用 100ms 周期:quota_us = cpu_ms × 100。cpu_ms=50 → "5000 100000"(5% 带宽;cpu_ms=500 才是半数)。
pub fn cpu_max_line(cpu_ms: u32) -> String {
    format!("{} 100000", cpu_ms as u64 * 100)
}

/// pids.max 行格式:0 表示 "max"(不限),正数写十进制上限(M6 防 fork bomb)
pub fn pids_max_line(pids_max: u32) -> String {
    if pids_max == 0 {
        "max".into()
    } else {
        pids_max.to_string()
    }
}

pub fn available() -> bool {
    Path::new(CGROUP_BASE).join("cgroup.controllers").exists()
}

/// 将 pids.max 写入指定 cgroup 目录:
/// 仅当 pids_max > 0 且内核启用了 pids controller(存在 pids.max 文件)时写入,
/// 兼容未开启 CONFIG_CGROUP_PIDS 的极简测试内核。
pub fn apply_pids_max(dir: &Path, pids_max: u32) -> std::io::Result<()> {
    if pids_max == 0 {
        return Ok(());
    }
    let p = dir.join("pids.max");
    if p.exists() {
        std::fs::write(p, pids_max_line(pids_max))?;
    }
    Ok(())
}

/// 确保 /sys/fs/cgroup/agents 父目录存在且启用了 cpu/memory/(可选)pids 子树控制器。
/// 标准 Linux 宿主(无 init.sh 预配置)上必须由 agentd 自主下放控制器,否则子目录缺 cpu.max/memory.max。
pub fn ensure_agents_subtree() -> std::io::Result<PathBuf> {
    let base = Path::new(CGROUP_BASE);
    let agents = base.join("agents");
    std::fs::create_dir_all(&agents)?;
    // 尽量下放 +cpu +memory +pids;若内核未开 pids controller 则退回 +cpu +memory
    for dir in [base, agents.as_path()] {
        let ctrl = dir.join("cgroup.subtree_control");
        if ctrl.exists() {
            let cur = std::fs::read_to_string(&ctrl).unwrap_or_default();
            if !cur.contains("cpu") || !cur.contains("memory") || !cur.contains("pids") {
                if std::fs::write(&ctrl, "+cpu +memory +pids").is_err() {
                    let _ = std::fs::write(&ctrl, "+cpu +memory");
                }
            }
        }
    }
    Ok(agents)
}

pub fn create(aid: Aid, q: &Quota) -> std::io::Result<PathBuf> {
    let agents = ensure_agents_subtree()?;
    let dir = agents.join(aid.to_string());
    std::fs::create_dir_all(&dir)?;
    if let Err(e) = std::fs::write(dir.join("cpu.max"), cpu_max_line(q.cpu_ms))
        .and_then(|_| std::fs::write(dir.join("memory.max"), q.mem_bytes.to_string()))
        .and_then(|_| apply_pids_max(&dir, q.pids_max))
    {
        // 回滚半成品:失败路径不得留目录(否则 do_spawn 拿不到路径,泄漏 cgroup)
        let _ = std::fs::remove_dir(&dir);
        return Err(e);
    }
    Ok(dir)
}

/// 回收 cgroup(进程退出后才可成功;内核异步释放进程引用时短暂 EBUSY 重试 5 次防目录泄漏)
pub fn destroy(dir: &Path) {
    for _ in 0..5 {
        match std::fs::remove_dir(dir) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
}

/// 从 memory.events 判断是否发生 oom_kill
pub fn oom_killed(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("memory.events"))
        .map(|t| t.lines().any(|l| l.starts_with("oom_kill ") && !l.ends_with(" 0")))
        .unwrap_or(false)
}

/// 启动恢复后清扫 agents cgroup 根下不再归属任何活体/接管 agent 的孤儿空目录
/// (例如某 agent 在 Zombie 10s 宽限期内恰好遇到 agentd 重启)。
/// 仅对纯数字 Aid 子目录执行非递归 rmdir: 若目录非空或仍有进程则内核返回 EBUSY/ENOTEMPTY 安全跳过。
pub fn sweep_orphans_in(agents_root: &Path, keep_aids: &std::collections::HashSet<Aid>) -> usize {
    let Ok(entries) = std::fs::read_dir(agents_root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(aid) = name.parse::<Aid>() else {
            continue;
        };
        if keep_aids.contains(&aid) {
            continue;
        }
        if std::fs::remove_dir(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn sweep_orphans(keep_aids: &std::collections::HashSet<Aid>) -> usize {
    sweep_orphans_in(&Path::new(CGROUP_BASE).join("agents"), keep_aids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pids_max_format_and_apply() {
        assert_eq!(pids_max_line(0), "max");
        assert_eq!(pids_max_line(64), "64");

        let dir = std::env::temp_dir().join(format!("rongos-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // pids.max 不存在时静默跳过(兼容无 CONFIG_CGROUP_PIDS 内核)
        apply_pids_max(&dir, 32).unwrap();
        // 存在时写入上限
        let p = dir.join("pids.max");
        std::fs::write(&p, "max").unwrap();
        apply_pids_max(&dir, 32).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "32");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_orphans_removes_only_empty_untracked_aid_dirs() {
        let root = std::env::temp_dir().join(format!("rongos-cg-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("11")).unwrap();
        std::fs::create_dir_all(root.join("12")).unwrap();
        std::fs::create_dir_all(root.join("13")).unwrap();
        std::fs::write(root.join("13/busy"), b"1").unwrap();
        std::fs::create_dir_all(root.join("not-an-aid")).unwrap();

        let mut keep = std::collections::HashSet::new();
        keep.insert(12);
        let removed = sweep_orphans_in(&root, &keep);
        assert_eq!(removed, 1);
        assert!(!root.join("11").exists());
        assert!(root.join("12").exists());
        assert!(root.join("13").exists());
        assert!(root.join("not-an-aid").exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
