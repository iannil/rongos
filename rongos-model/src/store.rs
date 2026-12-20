//! 落盘:是否已装、.part 校验后转正、active-task 读写。

use crate::manifest::Model;
use crate::paths::Paths;
use crate::sha256::sha256_file;
use std::io::Write;
use std::path::Path;

#[derive(Debug)]
pub enum FinishError {
    Io(String),
    Sha { got: String, want: String },
    /// .part 比清单里的 size 短:没下完,不算 SHA、也不删 .part,等下次续传。
    Short { have: u64, want: u64 },
}

/// 已装 = 模型文件在、大小与清单一致(清单给了大小)、sidecar 的 SHA-256 与清单一致。
/// 系统档随镜像落盘、没有 sidecar,只看大小。
pub fn installed(paths: &Paths, m: &Model) -> bool {
    let file = paths.model_file(&m.slot, &m.id);
    let Ok(meta) = std::fs::metadata(&file) else { return false };
    if let Some(size) = m.size {
        if meta.len() != size {
            return false;
        }
    }
    match std::fs::read_to_string(paths.sha_file(&m.slot, &m.id)) {
        Ok(side) => side.split_whitespace().next().is_some_and(|s| s.eq_ignore_ascii_case(&m.sha256)),
        Err(_) => m.slot == "system" && m.size.is_some(),
    }
}

/// --from-file:拷到 .part(覆盖已有的 .part),返回字节数。
pub fn copy_from_file(src: &Path, part: &Path) -> std::io::Result<u64> {
    let mut r = std::fs::File::open(src)?;
    let mut w = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(part)?;
    let n = std::io::copy(&mut r, &mut w)?;
    w.sync_all()?;
    Ok(n)
}

/// 校验 .part:比清单里的 size 短就报 Short(不算 SHA、也不删 .part,等下次续传);
/// 长度够(或清单没给大小)才校验 SHA-256:相符就 fsync、改名成 model.gguf、写 model.sha256;
/// 不符就删掉 .part 并报 Sha(目录里已有的正式文件不动)。
pub fn verify_and_finish(paths: &Paths, m: &Model, part: &Path) -> Result<(), FinishError> {
    let len = std::fs::metadata(part)
        .map_err(|e| FinishError::Io(format!("读 {} 失败: {e}", part.display())))?
        .len();
    if let Some(size) = m.size {
        if len < size {
            return Err(FinishError::Short { have: len, want: size });
        }
    }
    let got = sha256_file(part).map_err(|e| FinishError::Io(format!("读 {} 失败: {e}", part.display())))?;
    if !got.eq_ignore_ascii_case(&m.sha256) {
        let _ = std::fs::remove_file(part);
        return Err(FinishError::Sha { got, want: m.sha256.clone() });
    }
    let final_path = paths.model_file(&m.slot, &m.id);
    if let Some(dir) = final_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| FinishError::Io(format!("建 {} 失败: {e}", dir.display())))?;
    }
    std::fs::File::open(part)
        .and_then(|f| f.sync_all())
        .map_err(|e| FinishError::Io(format!("fsync {} 失败: {e}", part.display())))?;
    std::fs::rename(part, &final_path)
        .map_err(|e| FinishError::Io(format!("改名到 {} 失败: {e}", final_path.display())))?;
    let len = std::fs::metadata(&final_path).map(|x| x.len()).unwrap_or(0);
    let side = paths.sha_file(&m.slot, &m.id);
    let mut f = std::fs::File::create(&side).map_err(|e| FinishError::Io(format!("写 {} 失败: {e}", side.display())))?;
    f.write_all(format!("{} {}\n", m.sha256.to_ascii_lowercase(), len).as_bytes())
        .map_err(|e| FinishError::Io(format!("写 {} 失败: {e}", side.display())))?;
    f.sync_all().map_err(|e| FinishError::Io(format!("fsync {} 失败: {e}", side.display())))?;
    Ok(())
}

/// active-task 的内容(去掉空白);文件不存在或为空返回 None。
pub fn active_task(paths: &Paths) -> Option<String> {
    let text = std::fs::read_to_string(paths.active_task()).ok()?;
    let id = text.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

/// 写 / 删 active-task(写走 tmp + rename,serve 不会读到半截)。
pub fn set_active(paths: &Paths, id: Option<&str>) -> std::io::Result<()> {
    let path = paths.active_task();
    match id {
        Some(id) => {
            std::fs::create_dir_all(&paths.root)?;
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, format!("{id}\n"))?;
            std::fs::rename(&tmp, &path)
        }
        None => match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rongos-model-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn paths(root: &Path) -> Paths {
        Paths::new(
            root.join("models"),
            root.join("run"),
            root.join("log"),
            root.join("gateway.env"),
            root.join("gateway.pid"),
            root.join("models/bin/llama-server"),
        )
    }

    fn model(id: &str, slot: &str, size: Option<u64>, sha: &str) -> Model {
        Model {
            id: id.into(),
            slot: slot.into(),
            path: "x".into(),
            size,
            sha256: sha.into(),
            min_ram_gib: 0,
            min_disk_gib: 0,
            source: String::new(),
        }
    }

    #[test]
    fn task_model_is_installed_only_with_matching_sidecar() {
        let d = tmp("installed");
        let p = paths(&d);
        let m = model("t", "task", Some(3), "abc");
        assert!(!installed(&p, &m));
        let f = p.model_file("task", "t");
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, b"abc").unwrap();
        assert!(!installed(&p, &m), "没有 sidecar 不算已装");
        std::fs::write(p.sha_file("task", "t"), "abc 3\n").unwrap();
        assert!(installed(&p, &m));
        std::fs::write(p.sha_file("task", "t"), "other 3\n").unwrap();
        assert!(!installed(&p, &m), "sidecar 与清单不符");
        std::fs::write(p.sha_file("task", "t"), "abc 3\n").unwrap();
        std::fs::write(&f, b"abcd").unwrap();
        assert!(!installed(&p, &m), "大小与清单不符");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn system_model_without_sidecar_counts_by_size() {
        let d = tmp("system");
        let p = paths(&d);
        let m = model("small", "system", Some(3), "abc");
        std::fs::create_dir_all(&p.root).unwrap();
        std::fs::write(p.model_file("system", "small"), b"abc").unwrap();
        assert!(installed(&p, &m));
        let unknown = model("small", "system", None, "abc");
        assert!(!installed(&p, &unknown), "大小未知又没有 sidecar 时不能认定已装");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn verify_and_finish_promotes_part_and_rejects_bad_sha() {
        let d = tmp("finish");
        let p = paths(&d);
        let want = crate::sha256::sha256_bytes(b"hello");
        let m = model("t", "task", Some(5), &want);
        let part = p.part_file("task", "t");
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, b"hello").unwrap();
        verify_and_finish(&p, &m, &part).unwrap();
        assert_eq!(std::fs::read(p.model_file("task", "t")).unwrap(), b"hello");
        assert_eq!(std::fs::read_to_string(p.sha_file("task", "t")).unwrap(), format!("{want} 5\n"));
        assert!(!part.exists());

        let bad = model("t", "task", Some(5), "0000000000000000000000000000000000000000000000000000000000000000");
        std::fs::write(&part, b"hello").unwrap();
        match verify_and_finish(&p, &bad, &part) {
            Err(FinishError::Sha { got, want: w }) => {
                assert_eq!(got, want);
                assert_eq!(w.len(), 64);
            }
            other => panic!("应报 SHA 不符: {other:?}"),
        }
        assert!(!part.exists(), "SHA 不符必须删掉 .part");
        assert_eq!(std::fs::read(p.model_file("task", "t")).unwrap(), b"hello", "已有的正式文件不动");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn short_part_is_not_hashed_and_not_removed() {
        let d = tmp("short");
        let p = paths(&d);
        let want = crate::sha256::sha256_bytes(b"hello");
        let m = model("t", "task", Some(5), &want);
        let part = p.part_file("task", "t");
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, b"hel").unwrap();
        match verify_and_finish(&p, &m, &part) {
            Err(FinishError::Short { have, want: w }) => {
                assert_eq!(have, 3);
                assert_eq!(w, 5);
            }
            other => panic!("应报没下完: {other:?}"),
        }
        assert_eq!(std::fs::read(&part).unwrap(), b"hel", ".part 要留着续传");
        assert!(!p.model_file("task", "t").exists());
        assert!(!p.sha_file("task", "t").exists());

        // 清单没给大小时照旧走 SHA(不判短)。
        let unknown = model("t", "task", None, &want);
        std::fs::write(&part, b"hel").unwrap();
        assert!(matches!(verify_and_finish(&p, &unknown, &part), Err(FinishError::Sha { .. })));
        assert!(!part.exists(), "SHA 不符仍然删 .part");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn active_task_round_trip() {
        let d = tmp("active");
        let p = paths(&d);
        assert_eq!(active_task(&p), None);
        set_active(&p, Some("8b")).unwrap();
        assert_eq!(std::fs::read_to_string(p.active_task()).unwrap(), "8b\n");
        assert_eq!(active_task(&p).as_deref(), Some("8b"));
        set_active(&p, None).unwrap();
        assert!(!p.active_task().exists());
        assert_eq!(active_task(&p), None);
        set_active(&p, None).unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn copy_from_file_truncates_existing_part() {
        let d = tmp("copy");
        let p = paths(&d);
        let src = d.join("src.gguf");
        std::fs::write(&src, b"0123456789").unwrap();
        let part = p.part_file("task", "t");
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, b"xxxxxxxxxxxxxxxxxxxx").unwrap();
        assert_eq!(copy_from_file(&src, &part).unwrap(), 10);
        assert_eq!(std::fs::read(&part).unwrap(), b"0123456789");
        assert!(copy_from_file(&d.join("absent"), &part).is_err());
        std::fs::remove_dir_all(&d).ok();
    }
}
