//! 把路径参数约束到 root 内：解析符号链接后要求位于 root 之下。

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// `value` 为相对路径时按 `root.join(value)` 解析，为绝对路径时保持不变。
/// 最深的存在祖先 canonicalize 后必须以 root 的规范路径为前缀；不存在部分不得含 `..`。
pub fn confine_path(root: &Path, value: &str) -> Result<PathBuf, String> {
    let root_canon = root
        .canonicalize()
        .map_err(|e| format!("根目录不可访问 ({}): {e}", root.display()))?;
    let candidate = if value.is_empty() {
        root_canon.clone()
    } else {
        root_canon.join(value)
    };
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = candidate.as_path();
    loop {
        match cur.canonicalize() {
            Ok(canon) => {
                if !canon.starts_with(&root_canon) {
                    return Err(format!("路径越界: {value}"));
                }
                let mut out = canon;
                for name in tail.iter().rev() {
                    out.push(name);
                }
                return Ok(out);
            }
            Err(_) => {
                let name = cur
                    .file_name()
                    .ok_or_else(|| format!("路径非法: {value}"))?;
                let parent = cur
                    .parent()
                    .ok_or_else(|| format!("路径非法: {value}"))?;
                tail.push(name.to_os_string());
                cur = parent;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tag: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().join(format!("rongos-pathconf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/file.txt"), "ok").unwrap();
        std::fs::write(base.join("outside.txt"), "secret").unwrap();
        std::os::unix::fs::symlink(base.join("outside.txt"), root.join("link")).unwrap();
        (base, root.canonicalize().unwrap())
    }

    #[test]
    fn confine_path_covers_six_cases() {
        let (base, root) = fixture("six");
        // 1. root 内相对路径
        assert_eq!(confine_path(&root, "sub/file.txt").unwrap(), root.join("sub/file.txt"));
        // 2. root 内绝对路径
        let abs = root.join("sub/file.txt");
        assert_eq!(confine_path(&root, abs.to_str().unwrap()).unwrap(), abs);
        // 3. root 外绝对路径
        assert!(confine_path(&root, "/etc/hosts").is_err());
        assert!(confine_path(&root, base.join("outside.txt").to_str().unwrap()).is_err());
        // 4. ..
        assert!(confine_path(&root, "../outside.txt").is_err());
        assert!(confine_path(&root, "sub/../../outside.txt").is_err());
        // 5. 符号链接逃逸
        assert!(confine_path(&root, "link").is_err());
        // 6. 尚不存在的写入路径
        assert_eq!(confine_path(&root, "new/dir/out.bin").unwrap(), root.join("new/dir/out.bin"));
        assert!(confine_path(&root, "new/../../out.bin").is_err());
        // 空字符串视为 root 本身
        assert_eq!(confine_path(&root, "").unwrap(), root);
        // root 不存在
        assert!(confine_path(&base.join("nope"), "x").is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
