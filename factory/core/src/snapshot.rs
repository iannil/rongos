//! 14.3 工作区快照摘要（core）：只同步批准的工作区输入。
//!
//! 递归收集普通文件（含隐藏文件），任何符号链接条目直接拒绝（fail-closed）；
//! 相对路径统一用 `/` 分隔并按字典序排序，摘要对同一工作区内容保持确定性。
//! `root_digest` 为已排序 `entries` 的确定性 JSON 序列化内容的 SHA-256。

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    /// 相对工作区根目录的路径（`/` 分隔）
    pub path: String,
    /// 文件内容 SHA-256（小写 hex）
    pub sha256: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifest {
    pub root_digest: String,
    pub entries: Vec<SnapshotEntry>,
    pub total_bytes: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn relative_display(root: &Path, path: &Path) -> Result<String, String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| format!("快照路径不在工作区内: {}", path.display()))?;
    let mut parts = Vec::new();
    for component in rel.components() {
        match component {
            std::path::Component::Normal(part) => parts.push(
                part.to_str()
                    .ok_or_else(|| format!("工作区路径不是合法 UTF-8: {}", path.display()))?,
            ),
            _ => {
                return Err(format!("工作区路径含非法片段: {}", path.display()));
            }
        }
    }
    Ok(parts.join("/"))
}

fn walk(
    root: &Path,
    dir: &Path,
    max_total_bytes: u64,
    entries: &mut Vec<SnapshotEntry>,
    total_bytes: &mut u64,
) -> Result<(), String> {
    let mut children = std::fs::read_dir(dir)
        .map_err(|e| format!("读取工作区目录 {} 失败: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("读取工作区目录 {} 失败: {e}", dir.display()))?;
    children.sort_by_key(|entry| entry.path());
    for child in children {
        let path: PathBuf = child.path();
        let rel = relative_display(root, &path)?;
        let meta = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("读取工作区条目 {rel} 失败: {e}"))?;
        let file_type = meta.file_type();
        if file_type.is_symlink() {
            return Err(format!("工作区包含符号链接，拒绝生成快照: {rel}"));
        }
        if file_type.is_dir() {
            walk(root, &path, max_total_bytes, entries, total_bytes)?;
            continue;
        }
        if !file_type.is_file() {
            return Err(format!("工作区包含非常规文件，拒绝生成快照: {rel}"));
        }
        let size = meta.len();
        let next_total = total_bytes.saturating_add(size);
        if next_total > max_total_bytes {
            return Err(format!(
                "工作区快照总大小超过上限 {max_total_bytes} 字节（条目 {rel} 将达 {next_total} 字节）"
            ));
        }
        let bytes =
            std::fs::read(&path).map_err(|e| format!("读取工作区文件 {rel} 失败: {e}"))?;
        *total_bytes = next_total;
        entries.push(SnapshotEntry {
            path: rel,
            sha256: sha256_hex(&bytes),
            size: bytes.len() as u64,
        });
    }
    Ok(())
}

/// 生成工作区快照清单。空工作区返回空 `entries` 与空清单摘要（合法）；
/// 符号链接、非常规文件或总字节超出 `max_total_bytes` 一律返回 `Err`。
pub fn create_workspace_snapshot(
    root: &Path,
    max_total_bytes: u64,
) -> Result<SnapshotManifest, String> {
    let root_meta = std::fs::symlink_metadata(root)
        .map_err(|e| format!("工作区根目录不可访问 {}: {e}", root.display()))?;
    if root_meta.file_type().is_symlink() {
        return Err(format!("工作区根目录是符号链接，拒绝生成快照: {}", root.display()));
    }
    if !root_meta.is_dir() {
        return Err(format!("工作区根不是目录: {}", root.display()));
    }
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    walk(root, root, max_total_bytes, &mut entries, &mut total_bytes)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let serialized = serde_json::to_vec(&entries)
        .map_err(|e| format!("序列化快照条目失败: {e}"))?;
    let root_digest = sha256_hex(&serialized);
    Ok(SnapshotManifest {
        root_digest,
        entries,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "factory-core-snap-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn snapshot_is_deterministic_and_sorted_with_slashes() {
        let root = tmp_dir("det");
        std::fs::create_dir_all(root.join("b/nested")).unwrap();
        std::fs::create_dir_all(root.join(".hidden")).unwrap();
        std::fs::write(root.join("z.txt"), b"zeta").unwrap();
        std::fs::write(root.join("b/nested/file.rs"), b"fn main() {}").unwrap();
        std::fs::write(root.join(".hidden/secret"), b"0123456789").unwrap();
        std::fs::write(root.join("a.txt"), b"alpha").unwrap();

        let first = create_workspace_snapshot(&root, 1_000).unwrap();
        let second = create_workspace_snapshot(&root, 1_000).unwrap();
        assert_eq!(first, second, "同一内容两次快照必须一致");

        let paths: Vec<&str> = first.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![".hidden/secret", "a.txt", "b/nested/file.rs", "z.txt"],
            "隐藏文件必须包含，路径用 / 分隔并按字典序排序"
        );
        assert_eq!(first.total_bytes, 10 + 5 + 12 + 4);

        let by_path = |p: &str| first.entries.iter().find(|e| e.path == p).unwrap();
        assert_eq!(by_path("a.txt").sha256, sha256_hex(b"alpha"));
        assert_eq!(by_path("a.txt").size, 5);
        assert_eq!(by_path("b/nested/file.rs").sha256, sha256_hex(b"fn main() {}"));
        assert_eq!(by_path(".hidden/secret").size, 10);

        let expected_root = sha256_hex(&serde_json::to_vec(&first.entries).unwrap());
        assert_eq!(first.root_digest, expected_root, "root_digest 为 entries 序列化的 sha256");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn empty_workspace_is_valid_with_empty_manifest_digest() {
        let root = tmp_dir("empty");
        let manifest = create_workspace_snapshot(&root, 0).unwrap();
        assert!(manifest.entries.is_empty());
        assert_eq!(manifest.total_bytes, 0);
        assert_eq!(manifest.root_digest, sha256_hex(b"[]"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn any_symlink_entry_is_rejected_fail_closed() {
        let root = tmp_dir("symlink");
        std::fs::write(root.join("ok.txt"), b"ok").unwrap();
        let outside = tmp_dir("symlink-outside");
        std::fs::write(outside.join("target.txt"), b"secret").unwrap();
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(outside.join("target.txt"), &link).unwrap();
        let err = create_workspace_snapshot(&root, 1_000).unwrap_err();
        assert!(
            err.contains("符号链接") || err.to_lowercase().contains("symlink"),
            "符号链接必须拒绝: {err}"
        );

        // 子目录中的符号链接同样拒绝（指向目录也不行）
        std::fs::remove_file(&link).unwrap();
        let dir_link = root.join("dir-link");
        std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
        let err = create_workspace_snapshot(&root, 1_000).unwrap_err();
        assert!(
            err.contains("符号链接") || err.to_lowercase().contains("symlink"),
            "目录符号链接必须拒绝: {err}"
        );

        // 根目录本身是符号链接也拒绝
        let root_link = tmp_dir("root-link-parent").join("current");
        std::os::unix::fs::symlink(&outside, &root_link).unwrap();
        assert!(create_workspace_snapshot(&root_link, 1_000).is_err());

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
        std::fs::remove_dir_all(root_link.parent().unwrap()).unwrap();
    }

    #[test]
    fn total_bytes_over_limit_is_rejected_with_limit_in_message() {
        let root = tmp_dir("limit");
        std::fs::write(root.join("a.bin"), vec![0u8; 6]).unwrap();
        std::fs::write(root.join("b.bin"), vec![0u8; 5]).unwrap();

        // 恰好等于上限合法
        let ok = create_workspace_snapshot(&root, 11).unwrap();
        assert_eq!(ok.total_bytes, 11);

        let err = create_workspace_snapshot(&root, 10).unwrap_err();
        assert!(err.contains("上限"), "超限文案必须含上限: {err}");
        assert!(err.contains("10"), "超限文案必须含具体上限值: {err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn relative_paths_are_contained_under_root() {
        let root = tmp_dir("contain");
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/x"), b"x").unwrap();
        let manifest = create_workspace_snapshot(&root, 100).unwrap();
        for entry in &manifest.entries {
            let p = Path::new(&entry.path);
            assert!(!p.is_absolute(), "快照路径必须为相对路径: {}", entry.path);
            assert!(
                !p.components()
                    .any(|c| matches!(c, std::path::Component::ParentDir)),
                "快照路径不得含 ..: {}",
                entry.path
            );
            assert!(!entry.path.contains('\\'), "快照路径统一用 /: {}", entry.path);
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
