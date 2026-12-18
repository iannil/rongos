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
