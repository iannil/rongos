//! 14.3 个人记忆生命周期（core）：按主体隔离、导出和删除。
//!
//! 记忆是用户个人数据而非工厂 WAL 数据，独立文件化存储在
//! `<root>/<principal>.json`（每主体一文件、文件内含 `principal` 自证归属）。
//! 目录懒建；损坏的 JSON 或与主体不一致的文件一律 fail-closed。
//! 保存用原子写（`.tmp` + `sync_all` + `rename`）；删除是真空删（文件内记录更新为空）。

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAX_MEMORY_CONTENT_BYTES: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MemoryRecord {
    pub id: String,
    pub content: String,
    pub digest: String,
    pub created_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct MemoryFile {
    principal: String,
    #[serde(default)]
    records: Vec<MemoryRecord>,
}

#[derive(Clone, Debug)]
pub struct MemoryStore {
    root: PathBuf,
    records: BTreeMap<String, Vec<MemoryRecord>>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 主体名只允许字母数字与 `.-_@`，且长度受限；非法主体不得作为文件名。
pub fn validate_principal(principal: &str) -> Result<(), String> {
    if principal.is_empty() || principal.len() > 64 {
        return Err(format!("非法主体名: {principal:?}"));
    }
    if principal == "." || principal == ".." {
        return Err(format!("非法主体名: {principal:?}"));
    }
    if !principal
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
    {
        return Err(format!(
            "非法主体名（仅允许字母数字与 .-_@）: {principal:?}"
        ));
    }
    Ok(())
}

fn sort_records(records: &mut [MemoryRecord]) {
    records.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn next_id(records: &BTreeMap<String, Vec<MemoryRecord>>, now_ms: u64) -> String {
    let prefix = format!("m-{now_ms:013}-");
    let mut max_seq: u64 = 0;
    for list in records.values() {
        for record in list {
            if let Some(rest) = record.id.strip_prefix(&prefix) {
                if let Ok(seq) = rest.parse::<u64>() {
                    max_seq = max_seq.max(seq);
                }
            }
        }
    }
    format!("m-{now_ms:013}-{:04}", max_seq.saturating_add(1))
}

impl MemoryStore {
    /// 不触碰文件系统的空存储：不探测、不加载根目录。生产构造必须随后经
    /// `open`（或 daemon 的 `with_memory_root`）显式打开配置根。
    pub fn unopened(root: &Path) -> Self {
        Self { root: root.to_path_buf(), records: BTreeMap::new() }
    }

    /// 打开记忆存储：根目录不存在视为空（懒建）；已有 JSON 文件逐个加载，
    /// 损坏 JSON、非法主体名、主体自证不一致或摘要不符一律返回 `Err`。
    /// 已存在的根目录收紧为仅属主可访问（`0700`）。
    pub fn open(root: &Path) -> Result<Self, String> {
        match std::fs::symlink_metadata(root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("记忆根目录是符号链接: {}", root.display()));
                }
                if !meta.is_dir() {
                    return Err(format!("记忆根路径不是目录: {}", root.display()));
                }
                std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("收紧记忆根目录 {} 权限失败: {e}", root.display()))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self { root: root.to_path_buf(), records: BTreeMap::new() });
            }
            Err(e) => return Err(format!("检查记忆根目录 {} 失败: {e}", root.display())),
        }
        let mut store = Self { root: root.to_path_buf(), records: BTreeMap::new() };
        let entries = std::fs::read_dir(root)
            .map_err(|e| format!("读取记忆目录 {} 失败: {e}", root.display()))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| format!("读取记忆目录 {} 条目失败: {e}", root.display()))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".json") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| format!("检查记忆文件 {} 失败: {e}", path.display()))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(format!("记忆文件必须是普通文件: {}", path.display()));
            }
            let principal = name
                .strip_suffix(".json")
                .unwrap_or(name)
                .to_string();
            validate_principal(&principal)
                .map_err(|e| format!("记忆文件 {} 主体名非法: {e}", path.display()))?;
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("读取记忆文件 {} 失败: {e}", path.display()))?;
            let file: MemoryFile = serde_json::from_str(&text)
                .map_err(|e| format!("解析记忆文件 {} 失败: {e}", path.display()))?;
            if file.principal != principal {
                return Err(format!(
                    "记忆文件 {} 的主体自证不符: 文件内 {} != 文件名 {principal}",
                    path.display(),
                    file.principal
                ));
            }
            let mut records = file.records;
            for record in &records {
                if record.id.trim().is_empty() {
                    return Err(format!("记忆文件 {} 含空记录 ID", path.display()));
                }
                if record.digest != sha256_hex(record.content.as_bytes()) {
                    return Err(format!(
                        "记忆文件 {} 的记录 {} 摘要不符（fail-closed）",
                        path.display(),
                        record.id
                    ));
                }
            }
            sort_records(&mut records);
            for pair in records.windows(2) {
                if pair[0].id == pair[1].id {
                    return Err(format!(
                        "记忆文件 {} 含重复记录 ID: {}",
                        path.display(),
                        pair[0].id
                    ));
                }
            }
            store.records.insert(principal, records);
        }
        Ok(store)
    }

    fn path_for(&self, principal: &str) -> Result<PathBuf, String> {
        validate_principal(principal)?;
        Ok(self.root.join(format!("{principal}.json")))
    }

    /// 追加一条记忆：内容非空且不超过 64 KiB；`digest = sha256(content)`；
    /// ID 为 `m-<13 位毫秒>-<4 位序数>`，同一毫秒内单调唯一。
    pub fn put(
        &mut self,
        principal: &str,
        content: &str,
        now_ms: u64,
    ) -> Result<MemoryRecord, String> {
        validate_principal(principal)?;
        if content.trim().is_empty() {
            return Err("记忆内容不能为空".into());
        }
        if content.len() > MAX_MEMORY_CONTENT_BYTES {
            return Err(format!(
                "记忆内容超过上限 {MAX_MEMORY_CONTENT_BYTES} 字节"
            ));
        }
        let record = MemoryRecord {
            id: next_id(&self.records, now_ms),
            content: content.to_string(),
            digest: sha256_hex(content.as_bytes()),
            created_at_ms: now_ms,
        };
        let list = self.records.entry(principal.to_string()).or_default();
        list.push(record.clone());
        sort_records(list);
        Ok(record)
    }

    /// 某主体的全部记忆，按 `created_at_ms` 升序（同时刻按 ID 升序）。
    pub fn list(&self, principal: &str) -> Vec<&MemoryRecord> {
        self.records
            .get(principal)
            .map(|list| list.iter().collect())
            .unwrap_or_default()
    }

    /// 删除一条记忆：`Ok(true)` 表示删掉；`Ok(false)` 表示无此 ID。
    pub fn delete(&mut self, principal: &str, id: &str) -> Result<bool, String> {
        validate_principal(principal)?;
        let Some(list) = self.records.get_mut(principal) else {
            return Ok(false);
        };
        let before = list.len();
        list.retain(|record| record.id != id);
        Ok(list.len() != before)
    }

    /// 确定性 JSON 导出（含该主体的全部记录与摘要）。
    pub fn export(&self, principal: &str) -> String {
        let records: Vec<MemoryRecord> = self
            .records
            .get(principal)
            .map(|list| {
                let mut cloned = list.clone();
                sort_records(&mut cloned);
                cloned
            })
            .unwrap_or_default();
        let file = MemoryFile { principal: principal.to_string(), records };
        serde_json::to_string_pretty(&file).unwrap_or_else(|_| "{}".into())
    }

    /// 原子保存某主体的记忆文件（每主体一文件：`.tmp` + `sync_all` + `rename`）。
    /// 删除到空时仍写回空 `records` 数组，保证磁盘上确实不再留有该记录。
    pub fn save(&self, principal: &str) -> Result<(), String> {
        let path = self.path_for(principal)?;
        if let Some(dir) = path.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder
                .create(dir)
                .map_err(|e| format!("创建记忆目录 {} 失败: {e}", dir.display()))?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("收紧记忆目录 {} 权限失败: {e}", dir.display()))?;
        }
        let mut records = self.records.get(principal).cloned().unwrap_or_default();
        sort_records(&mut records);
        let file = MemoryFile { principal: principal.to_string(), records };
        let body = serde_json::to_vec_pretty(&file)
            .map_err(|e| format!("序列化主体 {principal} 的记忆失败: {e}"))?;
        let tmp = self.root.join(format!(
            "{principal}.json.{}.tmp",
            std::process::id()
        ));
        let write_result = (|| -> std::io::Result<()> {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            out.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            out.write_all(&body)?;
            out.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("写入记忆临时文件 {} 失败: {e}", tmp.display()));
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("替换记忆文件 {} 失败: {e}", path.display()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "factory-core-mem-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn put_list_delete_export_round_trip_is_deterministic() {
        let root = tmp_dir("roundtrip").join("memory");
        let mut store = MemoryStore::open(&root).expect("不存在目录视为空");
        assert!(!root.exists(), "open 目录懒建，不应立即创建根目录");

        let first = store.put("alice", "第一条记忆", 1_700_000_000_123).unwrap();
        let second = store.put("alice", "第二条记忆", 1_700_000_000_123).unwrap();
        let third = store.put("alice", "稍后一条", 1_700_000_000_456).unwrap();
        assert_eq!(first.id, "m-1700000000123-0001");
        assert_eq!(second.id, "m-1700000000123-0002");
        assert_eq!(third.id, "m-1700000000456-0001");
        assert_eq!(first.digest, sha256_hex("第一条记忆".as_bytes()));
        assert_eq!(first.created_at_ms, 1_700_000_000_123);
        assert_eq!(first.content, "第一条记忆");

        let listed = store.list("alice");
        assert_eq!(
            listed.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec![first.id.as_str(), second.id.as_str(), third.id.as_str()],
            "list 必须按 created_at 升序"
        );

        let exported = store.export("alice");
        let value: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(value["principal"], "alice");
        assert_eq!(value["records"].as_array().unwrap().len(), 3);
        assert_eq!(value["records"][0]["digest"], first.digest);
        assert_eq!(value["records"][2]["id"], third.id);
        assert_eq!(store.export("alice"), exported, "导出必须确定性");

        assert!(store.delete("alice", &second.id).unwrap());
        assert!(!store.delete("alice", &second.id).unwrap(), "重复删除返回 false");
        assert!(!store.delete("alice", "m-nope").unwrap());
        assert_eq!(store.list("alice").len(), 2);

        store.save("alice").unwrap();
        let path = root.join("alice.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(saved["principal"], "alice");
        assert_eq!(saved["records"].as_array().unwrap().len(), 2);

        // 重新打开：文件化内容仍在
        let reopened = MemoryStore::open(&root).unwrap();
        assert_eq!(reopened.list("alice").len(), 2);
        assert_eq!(reopened.export("alice"), store.export("alice"));

        // 真删：删空后文件写回空数组，重新打开为空
        let mut store = reopened;
        assert!(store.delete("alice", &first.id).unwrap());
        assert!(store.delete("alice", &third.id).unwrap());
        assert!(store.list("alice").is_empty());
        store.save("alice").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(saved["records"].as_array().unwrap().len(), 0);
        assert!(MemoryStore::open(&root).unwrap().list("alice").is_empty());

        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }

    #[test]
    fn bad_json_or_mismatched_principal_fails_closed() {
        let root = tmp_dir("badjson");
        std::fs::write(root.join("bob.json"), "{ not json").unwrap();
        let err = MemoryStore::open(&root).unwrap_err();
        assert!(err.contains("解析") || err.contains("JSON"), "坏 JSON 必须 Err: {err}");

        std::fs::write(
            root.join("bob.json"),
            r#"{"principal":"carol","records":[]}"#,
        )
        .unwrap();
        let err = MemoryStore::open(&root).unwrap_err();
        assert!(err.contains("自证不符"), "主体自证不符必须 Err: {err}");

        // 摘要不符也 fail-closed
        std::fs::write(
            root.join("bob.json"),
            r#"{"principal":"bob","records":[{"id":"m-1","content":"x","digest":"bad","created_at_ms":1}]}"#,
        )
        .unwrap();
        let err = MemoryStore::open(&root).unwrap_err();
        assert!(err.contains("摘要不符"), "摘要不符必须 Err: {err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn illegal_principal_is_rejected() {
        let root = tmp_dir("principal");
        let mut store = MemoryStore::open(&root).unwrap();
        for bad in ["", ".", "..", "a/b", "a b", "a\\b", "a%2f", "名字"] {
            assert!(validate_principal(bad).is_err(), "非法主体必须拒绝: {bad:?}");
            assert!(store.put(bad, "content", 1).is_err(), "put 必须拒绝 {bad:?}");
            assert!(store.delete(bad, "id").is_err(), "delete 必须拒绝 {bad:?}");
            assert!(store.save(bad).is_err(), "save 必须拒绝 {bad:?}");
        }
        for good in ["alice", "a.b-c_d@corp", "A1"] {
            assert!(validate_principal(good).is_ok(), "合法主体应放行: {good}");
        }
        // 内容边界：空与超 64 KiB 拒绝
        assert!(store.put("alice", "", 1).is_err());
        assert!(store.put("alice", "   ", 1).is_err());
        let too_big = "x".repeat(MAX_MEMORY_CONTENT_BYTES + 1);
        assert!(store.put("alice", &too_big, 1).is_err());
        let exact = "x".repeat(MAX_MEMORY_CONTENT_BYTES);
        assert!(store.put("alice", &exact, 1).is_ok());

        // 文件名永远落在根目录之下，不会因主体名穿越
        store.save("alice").unwrap();
        assert!(root.join("alice.json").is_file());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn save_is_atomic_and_leaves_no_tmp_file() {
        let root = tmp_dir("atomic");
        let mut store = MemoryStore::open(&root).unwrap();
        store.put("alice", "version-1", 10).unwrap();
        store.save("alice").unwrap();
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["alice.json".to_string()], "不得残留 .tmp 文件");
        let first = std::fs::read_to_string(root.join("alice.json")).unwrap();

        store.put("alice", "version-2", 20).unwrap();
        store.save("alice").unwrap();
        let second = std::fs::read_to_string(root.join("alice.json")).unwrap();
        assert_ne!(first, second);
        let parsed: serde_json::Value = serde_json::from_str(&second).unwrap();
        assert_eq!(parsed["records"].as_array().unwrap().len(), 2);
        let names: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["alice.json".to_string()]);
        assert!(MemoryStore::open(&root).unwrap().list("alice").len() == 2);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn principals_are_isolated_in_memory_and_on_disk() {
        let root = tmp_dir("isolation");
        let mut store = MemoryStore::open(&root).unwrap();
        let a = store.put("alice", "alice-only", 100).unwrap();
        let b = store.put("bob", "bob-only", 100).unwrap();
        assert_eq!(store.list("alice").len(), 1);
        assert_eq!(store.list("bob").len(), 1);
        assert_eq!(store.list("alice")[0].id, a.id);
        assert_eq!(store.list("bob")[0].id, b.id);
        assert_eq!(store.list("carol").len(), 0);

        let alice_export: serde_json::Value = serde_json::from_str(&store.export("alice")).unwrap();
        assert_eq!(alice_export["records"].as_array().unwrap().len(), 1);
        assert_eq!(alice_export["records"][0]["content"], "alice-only");
        assert!(!store.export("alice").contains("bob-only"));

        store.save("alice").unwrap();
        store.save("bob").unwrap();
        assert!(root.join("alice.json").is_file());
        assert!(root.join("bob.json").is_file());
        let alice_text = std::fs::read_to_string(root.join("alice.json")).unwrap();
        assert!(!alice_text.contains("bob-only"));
        assert!(store.delete("alice", &b.id).unwrap() == false, "不能跨主体删除");

        // 重新打开后隔离仍成立
        let reopened = MemoryStore::open(&root).unwrap();
        assert_eq!(reopened.list("alice").len(), 1);
        assert_eq!(reopened.list("bob").len(), 1);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn root_is_0700_and_files_are_0600() {
        use std::os::unix::fs::PermissionsExt;
        let root = tmp_dir("permissions").join("memory");
        let mut store = MemoryStore::open(&root).unwrap();
        assert!(!root.exists(), "open 目录懒建，不应立即创建根目录");
        store.put("alice", "sensitive", 1).unwrap();
        store.save("alice").unwrap();
        let root_mode = std::fs::metadata(&root).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700, "记忆根目录必须为 0700");
        let file_mode = std::fs::metadata(root.join("alice.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600, "记忆文件必须为 0600");

        // 既有的过宽根目录在 open 时收紧到 0700，文件仍可加载
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        let reopened = MemoryStore::open(&root).unwrap();
        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700,
            "open 必须收紧已存在的记忆根目录"
        );
        assert_eq!(reopened.list("alice").len(), 1);
        std::fs::remove_dir_all(root.parent().unwrap()).unwrap();
    }
}
