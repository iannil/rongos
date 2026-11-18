//! bundle manifest 解析与配额合并。

use abi::Quota;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug, Default)]
pub struct Manifest {
    pub name: String,
    pub entry: String,
    pub quota_cpu_ms: Option<u32>,
    pub quota_mem_bytes: Option<u64>,
    pub quota_wall_ms: Option<u64>,
}

/// 合并规则:requested 字段 >0 优先;否则 manifest;否则 ABI 默认。
/// 约定:cpu_ms/mem_bytes 为 0 表示"未指定";wall_ms 为 0 表示不限时(未指定同样不限时)。
pub fn resolve_quota(m: &Manifest, requested: &Quota) -> Quota {
    let d = Quota::default();
    Quota {
        cpu_ms: if requested.cpu_ms > 0 { requested.cpu_ms } else { m.quota_cpu_ms.unwrap_or(d.cpu_ms) },
        mem_bytes: if requested.mem_bytes > 0 { requested.mem_bytes } else { m.quota_mem_bytes.unwrap_or(d.mem_bytes) },
        wall_ms: if requested.wall_ms > 0 { requested.wall_ms } else { m.quota_wall_ms.unwrap_or(d.wall_ms) },
    }
}

/// 读取并校验 bundle:返回 (manifest, 入口路径)
pub fn load_bundle(bundle: &Path) -> Result<(Manifest, PathBuf), String> {
    let text = std::fs::read_to_string(bundle.join("manifest.toml"))
        .map_err(|e| format!("读取 manifest 失败: {e}"))?;
    let m: Manifest = toml::from_str(&text).map_err(|e| format!("manifest 非法: {e}"))?;
    let entry = bundle.join(&m.entry);
    if !entry.is_file() {
        return Err(format!("入口不存在: {}", entry.display()));
    }
    Ok((m, entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::Quota;

    fn manifest() -> Manifest {
        toml::from_str(
            "name = \"demo\"\nentry = \"agent\"\nquota_cpu_ms = 500\nquota_wall_ms = 5000\n",
        )
        .unwrap()
    }

    #[test]
    fn parse_manifest() {
        let m = manifest();
        assert_eq!(m.name, "demo");
        assert_eq!(m.entry, "agent");
        assert_eq!(m.quota_cpu_ms, Some(500));
        assert_eq!(m.quota_mem_bytes, None);
    }

    #[test]
    fn quota_precedence_requested_over_manifest_over_default() {
        let m = manifest();
        // 全未指定 → manifest 有值的用 manifest,否则默认
        let q = resolve_quota(&m, &Quota::unspecified());
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 256 * 1024 * 1024);
        assert_eq!(q.wall_ms, 5000);
        // requested 覆盖 manifest
        let req = Quota { cpu_ms: 0, mem_bytes: 4096, wall_ms: 999 };
        let q = resolve_quota(&m, &req);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 4096);
        assert_eq!(q.wall_ms, 999);
    }

    #[test]
    fn load_bundle_missing_entry_fails() {
        let dir = std::env::temp_dir().join(format!("rongos-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.toml"), "name = \"x\"\nentry = \"nope\"\n").unwrap();
        assert!(load_bundle(&dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
