//! 协作式检查点存储(spec §9:状态语义归 agent,持久化归 OS;OS 不解释 payload)。
//! 原子落盘:写同目录 .tmp 后 rename,崩溃不留半文件。

use abi::Aid;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// 存储根(spec §5:/var/lib/rongos/agents)。wait 回收不删除此目录(M3 深恢复需要)。
pub const CHECKPOINT_ROOT: &str = "/var/lib/rongos/agents";

pub fn path_for(root: &Path, aid: Aid) -> PathBuf {
    root.join(aid.to_string()).join("checkpoint")
}

/// 原子写 checkpoint;返回落盘路径。超上限由调用方(server 帧/负载校验)先行拒绝。
/// 权限收紧(终审 fix-now #1):目录 0o700、文件 0o600——checkpoint 是 agent 私有状态。
pub fn store_under(root: &Path, aid: Aid, payload: &[u8]) -> std::io::Result<PathBuf> {
    let dir = root.join(aid.to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let tmp = dir.join(".checkpoint.tmp");
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?
        .write_all(payload)?;
    let final_path = path_for(root, aid);
    std::fs::rename(&tmp, &final_path)?;
    Ok(final_path)
}

pub fn store(aid: Aid, payload: &[u8]) -> std::io::Result<PathBuf> {
    store_under(Path::new(CHECKPOINT_ROOT), aid, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_is_atomic_and_overwrites() {
        let root = std::env::temp_dir().join(format!("rongos-ckpt-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let p1 = store_under(&root, 9, b"tick=1").unwrap();
        assert_eq!(p1, path_for(&root, 9));
        assert_eq!(std::fs::read(&p1).unwrap(), b"tick=1");
        // 权限收紧(终审 fix-now #1):目录 0o700、文件 0o600
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(root.join("9")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "checkpoint 目录须 0o700");
        let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "checkpoint 文件须 0o600");
        let _ = store_under(&root, 9, b"tick=2").unwrap();
        assert_eq!(std::fs::read(&p1).unwrap(), b"tick=2", "覆盖写");
        let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "覆盖写后仍 0o600(rename 保留 tmp 的权限)");
        assert!(!root.join("9").join(".checkpoint.tmp").exists(), "tmp 不得残留");
        std::fs::remove_dir_all(&root).ok();
    }
}
