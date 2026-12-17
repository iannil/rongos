//! 标识符白名单（C4）：所有会拼进路径、脚本或挂载点的名字都必须先过这里。

/// 标识符：首字节 [a-z0-9]，其余 [a-z0-9._-]，不含 ".."，长度 1..=max（按字节）。
pub fn is_safe_id(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
    {
        return false;
    }
    !s.contains("..")
}

/// 版本：首字节 [A-Za-z0-9]，其余 [A-Za-z0-9._+-]，不含 ".."，长度 1..=max。
pub fn is_safe_version(s: &str, max: usize) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max {
        return false;
    }
    if !b[0].is_ascii_alphanumeric() {
        return false;
    }
    if !b[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+'))
    {
        return false;
    }
    !s.contains("..")
}

/// 相对路径：按 '/' 切分，每段都是 is_safe_id(_, 48)，段数 1..=max_segments。
pub fn is_safe_rel_path(s: &str, max_segments: usize) -> bool {
    let mut n = 0usize;
    for seg in s.split('/') {
        if !is_safe_id(seg, 48) {
            return false;
        }
        n += 1;
    }
    n >= 1 && n <= max_segments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_ids_reject_traversal_and_shell_metacharacters() {
        for ok in ["a", "0", "a1", "rel-v0.4", "a.b_c-d", "biz-sensor"] {
            assert!(is_safe_id(ok, 48), "应接受: {ok:?}");
        }
        for bad in [
            "", "..", ".", "a..b", "-x", ".x", "_x", "A", "aB", "a/b", "a\"b", "a b", "a$(b)",
            "a`b", "a\\b", "a;b", "é",
        ] {
            assert!(!is_safe_id(bad, 48), "应拒绝: {bad:?}");
        }
        assert!(is_safe_id(&"a".repeat(48), 48));
        assert!(!is_safe_id(&"a".repeat(49), 48));
    }

    #[test]
    fn safe_versions_reject_traversal_and_separators() {
        for ok in ["1.2.0", "0.1.0", "0.1.0-rc1+build.2", "V2"] {
            assert!(is_safe_version(ok, 32), "应接受: {ok:?}");
        }
        for bad in ["", "..", "v 1", ".1", "1/2", "1..2", "1\"", "1$(x)", "-1"] {
            assert!(!is_safe_version(bad, 32), "应拒绝: {bad:?}");
        }
        assert!(is_safe_version(&"1".repeat(32), 32));
        assert!(!is_safe_version(&"1".repeat(33), 32));
    }

    #[test]
    fn safe_rel_paths_require_safe_segments() {
        for ok in ["components", "components/biz-sensor", "a/b/c"] {
            assert!(is_safe_rel_path(ok, 8), "应接受: {ok:?}");
        }
        for bad in [
            "", "../etc", "/abs", "a//b", "a/", "a/../b", "a b", "a/.hidden", "a/b/c/d/e/f/g/h/i",
        ] {
            assert!(!is_safe_rel_path(bad, 8), "应拒绝: {bad:?}");
        }
    }
}
