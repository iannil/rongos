//! 生产级合规审计日志（P1）：
//! - 权限 0o600，目录 0o700
//! - 每条 JSONL 记录 O_APPEND + sync_data() 立即落盘（防 kill -9 丢失）
//! - 超过 max_bytes 自动大小轮转至 .1 文件

use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_AUDIT_MAX_BYTES: u64 = 16 * 1024 * 1024;

pub struct RotatingAuditLog {
    path: PathBuf,
    max_bytes: u64,
    lock: Mutex<()>,
}

impl RotatingAuditLog {
    pub fn new(path: PathBuf, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes: max_bytes.max(1024),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append<T: Serialize>(&self, kind: &str, record: &T) -> std::io::Result<()> {
        let _g = self.lock.lock().unwrap();
        if let Some(dir) = self.path.parent() {
            if !dir.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
        }
        if let Ok(meta) = std::fs::metadata(&self.path) {
            if meta.len() >= self.max_bytes {
                let rotated = PathBuf::from(format!("{}.1", self.path.display()));
                let _ = std::fs::rename(&self.path, &rotated);
            }
        }
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let wrapper = serde_json::json!({
            "ts_ms": ts_ms,
            "kind": kind,
            "record": record,
        });
        let mut line = serde_json::to_string(&wrapper).map_err(std::io::Error::other)?;
        line.push('\n');

        let mut f: File = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        f.sync_data()
    }

    pub fn read_tail(&self, max_lines: usize) -> Vec<String> {
        let _g = self.lock.lock().unwrap();
        let Ok(text) = std::fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        let lines: Vec<String> = text.lines().map(ToString::to_string).collect();
        if lines.len() <= max_lines {
            lines
        } else {
            lines[lines.len() - max_lines..].to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn audit_log_persists_with_0600_and_rotates() {
        let dir = std::env::temp_dir().join(format!("rongos-audit-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");
        let log = RotatingAuditLog::new(path.clone(), 1024);

        for i in 0..20 {
            log.append("governance", &serde_json::json!({ "seq": i, "msg": "x".repeat(80) }))
                .unwrap();
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "审计日志权限必须为 0600");
        assert!(
            PathBuf::from(format!("{}.1", path.display())).exists(),
            "超过 max_bytes 必须触发轮转"
        );
        let tail = log.read_tail(5);
        assert!(!tail.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
