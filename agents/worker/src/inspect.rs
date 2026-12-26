//! Offline operation. The factory assigns a local ordinal to each distinct content
//! digest. No file paths, credentials, commands or tool access enter this mode.
pub(super) fn summarize(input: &str) -> Option<String> {
    if input.len() > 32 * 1024 {
        return None;
    }
    let entries: Vec<(u32, u64)> = serde_json::from_str(input).ok()?;
    let files = entries.len();
    let mut sizes = std::collections::BTreeMap::new();
    let mut bytes = 0u64;
    let mut redundant = 0u64;
    for (id, size) in entries {
        bytes = bytes.checked_add(size)?;
        if let Some(previous) = sizes.insert(id, size) {
            if previous != size {
                return None;
            }
            redundant += size;
        }
    }
    let duplicates = files - sizes.len();
    Some(format!("snapshot-v1 files={files} bytes={bytes} duplicates={duplicates} redundant_bytes={redundant}"))
}
