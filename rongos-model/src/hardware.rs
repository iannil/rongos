//! 本机资源与门槛判定。

use std::path::{Path, PathBuf};

/// /proc/meminfo 的 MemTotal(MiB);读不到返回 0。
pub fn mem_total_mib() -> u64 {
    let Ok(text) = std::fs::read_to_string("/proc/meminfo") else { return 0 };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                return kb / 1024;
            }
        }
    }
    0
}

/// 最近的已存在祖先(路径本身不存在时向上找);statvfs 要一个能打开的路径。
pub fn nearest_existing(path: &Path) -> PathBuf {
    let mut p = path.to_path_buf();
    loop {
        if p.exists() {
            return p;
        }
        if !p.pop() {
            return PathBuf::from("/");
        }
    }
}

/// path 所在文件系统的可用空间(MiB)。
pub fn disk_free_mib(path: &Path) -> u64 {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let target = nearest_existing(path);
    let Ok(c) = CString::new(target.as_os_str().as_bytes()) else { return 0 };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return 0;
    }
    (st.f_bavail as u64).saturating_mul(st.f_frsize as u64) / 1_048_576
}

/// 门槛差值(MiB):需求 - 实有,不超过 0 记 0。
pub fn need_mib(min_gib: u64, have_mib: u64) -> u64 {
    min_gib.saturating_mul(1024).saturating_sub(have_mib)
}

/// list 的 ram= / disk= 字段。
pub fn need_field(min_gib: u64, have_mib: u64) -> String {
    match need_mib(min_gib, have_mib) {
        0 => "ok".into(),
        n => format!("need:{n}MiB"),
    }
}

/// 内存或磁盘任一不达门槛时返回说明文字。
pub fn threshold_reason(min_ram_gib: u64, min_disk_gib: u64, mem_mib: u64, disk_mib: u64) -> Option<String> {
    let ram = need_mib(min_ram_gib, mem_mib);
    let disk = need_mib(min_disk_gib, disk_mib);
    match (ram, disk) {
        (0, 0) => None,
        (r, 0) => Some(format!("内存不足:需要 {} MiB,本机 {} MiB(差 {} MiB)", min_ram_gib * 1024, mem_mib, r)),
        (0, d) => Some(format!("磁盘不足:需要 {} MiB,可用 {} MiB(差 {} MiB)", min_disk_gib * 1024, disk_mib, d)),
        (r, d) => Some(format!("内存不足(差 {} MiB)且磁盘不足(差 {} MiB)", r, d)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn need_and_field() {
        assert_eq!(need_mib(0, 100), 0);
        assert_eq!(need_mib(16, 16 * 1024), 0);
        assert_eq!(need_mib(16, 15 * 1024), 1024);
        assert_eq!(need_field(0, 0), "ok");
        assert_eq!(need_field(32, 2048), "need:30720MiB");
        assert_eq!(threshold_reason(0, 0, 2048, 100), None);
        assert_eq!(
            threshold_reason(16, 0, 2048, 100).unwrap(),
            "内存不足:需要 16384 MiB,本机 2048 MiB(差 14336 MiB)"
        );
        assert_eq!(
            threshold_reason(0, 8, 2048, 100).unwrap(),
            "磁盘不足:需要 8192 MiB,可用 100 MiB(差 8092 MiB)"
        );
        assert!(threshold_reason(16, 8, 2048, 100).unwrap().contains("且"));
    }

    #[test]
    fn host_resources_are_readable() {
        if cfg!(target_os = "linux") {
            assert!(mem_total_mib() > 0);
        }
        assert!(disk_free_mib(Path::new("/")) > 0);
        assert!(disk_free_mib(Path::new("/nonexistent-rongos/a/b")) > 0);
        assert_eq!(nearest_existing(Path::new("/nonexistent-rongos/a/b")), PathBuf::from("/"));
    }
}
