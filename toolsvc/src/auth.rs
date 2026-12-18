//! Bearer 令牌鉴权：常量时间比较、请求头解析与令牌文件加载。
//!
//! 任何错误信息都只带路径、权限与属主，不带令牌原文。

use std::path::Path;

/// 常量时间比较：长度不同直接 false，否则逐字节异或累加，最后判 0。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 从 `Authorization` 头里取 Bearer 令牌。
///
/// 头值去掉首尾空白后必须以 `Bearer `（不区分大小写）开头，取后面的部分，非空才返回。
pub fn bearer_token(header: Option<&str>) -> Option<&str> {
    let value = header?.trim();
    const PREFIX: &[u8] = b"Bearer ";
    let bytes = value.as_bytes();
    // 前缀是纯 ASCII，按字节比较不会切在多字节字符中间
    if bytes.len() <= PREFIX.len() || !bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let token = &value[PREFIX.len()..];
    (!token.is_empty()).then_some(token)
}

/// 读令牌文件。检查与客户端同类，但属主要求是本进程的有效 uid：
/// 容器里以 root 运行时就是 root 的文件，非 root 运行时要求文件属于自己。
pub fn load_token_file(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(path).map_err(|e| format!("读取令牌文件失败 ({}): {e}", path.display()))?;
    if !md.is_file() {
        return Err(format!("令牌文件不是普通文件: {}", path.display()));
    }
    let mode = md.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "令牌文件权限必须是 0600: {}（当前 {mode:04o}）",
            path.display()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid {
        return Err(format!(
            "令牌文件必须属于本进程 (uid={euid}): {}（当前 uid={}）",
            path.display(),
            md.uid()
        ));
    }
    if md.len() == 0 || md.len() > 4096 {
        return Err(format!("令牌文件为空或超过 4096 字节: {}", path.display()));
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("读取令牌文件失败 ({}): {e}", path.display()))?;
    let token = text.trim();
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err(format!("令牌文件内容非法: {}", path.display()));
    }
    Ok(token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_matches_only_identical_strings() {
        assert!(constant_time_eq("tok", "tok"));
        assert!(constant_time_eq("", ""), "两个空串相等");
        assert!(constant_time_eq("带空格 的令牌", "带空格 的令牌"));
        assert!(!constant_time_eq("tok", "tok1"), "长度不同直接 false");
        assert!(!constant_time_eq("tok", "toK"), "同长度但有一个字节不同");
        assert!(!constant_time_eq("abcdef", "abcdeg"), "只在末尾不同");
        assert!(!constant_time_eq("tok", ""));
    }

    #[test]
    fn bearer_token_accepts_only_the_bearer_scheme() {
        assert_eq!(bearer_token(Some("Bearer tok")), Some("tok"));
        assert_eq!(bearer_token(Some("bearer tok")), Some("tok"));
        assert_eq!(bearer_token(Some("BEARER tok")), Some("tok"));
        assert_eq!(bearer_token(Some("Basic tok")), None);
        assert_eq!(bearer_token(Some("Bearer")), None, "没有空格也没有值");
        assert_eq!(bearer_token(Some("Bearer ")), None, "值是空的");
        assert_eq!(bearer_token(None), None, "没有这个头");

        // 头值先去首尾空白，再查前缀
        assert_eq!(bearer_token(Some("  Bearer tok \t")), Some("tok"));

        // 前缀之后的文本原样保留，不再二次去空白
        assert_eq!(bearer_token(Some("Bearer  tok")), Some(" tok"));
        assert_eq!(bearer_token(Some("Bearer tok extra")), Some("tok extra"));
    }

    /// 不开套接字、不联网；按 uid 分支，任何 uid 下都应通过。
    #[test]
    fn load_token_file_rejects_unsafe_files() {
        let path = std::env::temp_dir().join(format!("rongos-toolsvc-token-{}.txt", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "tok").unwrap();

        // 权限检查排在属主检查之前：任何 uid 下 0644 都必须被拒
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
        let err = load_token_file(&path).unwrap_err();
        assert!(err.contains("0600"), "{err}");

        // 目录不是普通文件
        let dir = std::env::temp_dir().join(format!("rongos-toolsvc-token-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let err = load_token_file(&dir).unwrap_err();
        assert!(err.contains("不是普通文件"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);

        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        let oversized = "t".repeat(4097);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(load_token_file(&path).unwrap(), "tok");

            // 长度与内容检查排在属主检查之后：只有 root 才能走到它们
            std::fs::write(&path, "").unwrap();
            let err = load_token_file(&path).unwrap_err();
            assert!(err.contains("为空或超过 4096 字节"), "空文件必须被拒: {err}");

            std::fs::write(&path, &oversized).unwrap();
            let err = load_token_file(&path).unwrap_err();
            assert!(err.contains("为空或超过 4096 字节"), "超过 4096 字节必须被拒: {err}");

            for content in ["to\nk", "to\tk"] {
                std::fs::write(&path, content).unwrap();
                let err = load_token_file(&path).unwrap_err();
                assert!(err.contains("令牌文件内容非法"), "{content:?} 应被拒: {err}");
            }
        } else {
            // 非 root：测试自己建的文件就属于本进程，属主检查过得去，
            // 所以这里只断言不合规的输入都被拒，不绑定具体是哪条错误
            for content in ["", oversized.as_str(), "to\nk", "to\tk"] {
                std::fs::write(&path, content).unwrap();
                assert!(load_token_file(&path).is_err(), "非 root 下 {content:?} 也必须被拒");
            }
        }

        let _ = std::fs::remove_file(&path);
    }
}
