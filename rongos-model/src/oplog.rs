//! model.log:每个写操作追加一行 `<UTC> <action> <id> <ok|fail> <reason>`。

use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Unix 秒 → `YYYY-MM-DDTHH:MM:SSZ`(公历换算)。
pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn now_utc() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format_utc(secs)
}

/// 追加一行;写不进去不算错(日志不是功能)。reason 里的换行压成空格,空 reason 记 `-`。
pub fn append(path: &Path, action: &str, id: &str, ok: bool, reason: &str) {
    let reason = reason.replace(['\n', '\r'], " ");
    let reason = if reason.trim().is_empty() { "-".to_string() } else { reason };
    let line = format!("{} {} {} {} {}\n", now_utc(), action, id, if ok { "ok" } else { "fail" }, reason);
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_instants() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z", "闰日");
    }

    #[test]
    fn appends_one_line_per_call() {
        let p = std::env::temp_dir().join(format!("rongos-model-oplog-{}/model.log", std::process::id()));
        let _ = std::fs::remove_dir_all(p.parent().unwrap());
        append(&p, "install", "8b", true, "ok");
        append(&p, "install", "8b", false, "sha256 不符\n第二行");
        append(&p, "route", "local-only", true, "");
        let text = std::fs::read_to_string(&p).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].ends_with(" install 8b ok ok"));
        assert!(lines[1].ends_with(" install 8b fail sha256 不符 第二行"));
        assert!(lines[2].ends_with(" route local-only ok -"));
        for l in &lines {
            assert!(l.split(' ').count() >= 5);
        }
        std::fs::remove_dir_all(p.parent().unwrap()).ok();
    }
}
