//! OpenAPI 契约基线持久化：把「最后一次已加载契约」按 slot -> (app_id, contract)
//! 落盘，供 daemon 重启或 App 禁用再启用后继续作为 `changed-schema` 比较的 prior。
//! 基线属派生状态：文件缺失视为空基线，内容损坏必须 fail-closed 返回 Err，不得回退默认放行。

use crate::openapi::OpenApiContract;
use crate::ToolRegistry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

/// 与 AppRegistry 同目录的 OpenAPI 契约基线文件名。
pub const OPENAPI_BASELINE_FILE: &str = "openapi-contracts.json";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct OpenApiBaseline {
    /// slot -> (app_id, contract)
    #[serde(default)]
    pub contracts: BTreeMap<String, BaselineEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BaselineEntry {
    pub app_id: String,
    pub contract: OpenApiContract,
}

/// 读基线：文件不存在返回空基线；JSON 损坏或 IO 失败返回 Err（fail-closed）。
pub fn load_baseline(path: &Path) -> Result<OpenApiBaseline, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .map_err(|error| format!("OpenAPI 契约基线 {} 损坏: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(OpenApiBaseline::default()),
        Err(error) => Err(format!("读取 OpenAPI 契约基线 {} 失败: {error}", path.display())),
    }
}

/// 原子写基线：建父目录，写 `.tmp` 后 sync_all + rename。
pub fn save_baseline(path: &Path, baseline: &OpenApiBaseline) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| {
                format!("创建 OpenAPI 契约基线目录 {} 失败: {error}", parent.display())
            })?;
        }
    }
    let body = serde_json::to_vec_pretty(baseline)
        .map_err(|error| format!("序列化 OpenAPI 契约基线失败: {error}"))?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = std::fs::File::create(&tmp)
            .map_err(|error| format!("创建临时契约基线 {} 失败: {error}", tmp.display()))?;
        file.write_all(&body)
            .map_err(|error| format!("写入临时契约基线 {} 失败: {error}", tmp.display()))?;
        file.sync_all()
            .map_err(|error| format!("同步临时契约基线 {} 失败: {error}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|error| {
        let _ = std::fs::remove_file(&tmp);
        format!("替换 OpenAPI 契约基线 {} 失败: {error}", path.display())
    })
}

/// 从当前注册表提取基线：仅包含带 App 归属元数据的契约槽位。
pub fn baseline_from_registry(registry: &ToolRegistry) -> OpenApiBaseline {
    let mut baseline = OpenApiBaseline::default();
    for slot in registry.openapi.keys() {
        let Some(metadata) = registry.app_metadata_for_slot(slot) else {
            continue;
        };
        let Some(contract) = registry.contract_for_slot(slot) else {
            continue;
        };
        baseline.contracts.insert(
            slot.clone(),
            BaselineEntry {
                app_id: metadata.app_id.clone(),
                contract: contract.clone(),
            },
        );
    }
    baseline
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::ApprovalState;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("rongos-openapi-baseline-{tag}-{id}"));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn sample_contract() -> OpenApiContract {
        OpenApiContract {
            service: "widgets".into(),
            spec_digest: "sha256:abc".into(),
            revision: 2,
            state: ApprovalState::Reapproved,
            methods: Vec::new(),
        }
    }

    #[test]
    fn baseline_save_roundtrips_and_missing_file_is_empty() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("nested/apps/openapi-contracts.json");
        assert_eq!(load_baseline(&path).unwrap(), OpenApiBaseline::default());

        let mut baseline = OpenApiBaseline::default();
        baseline.contracts.insert(
            "mcp.widgets".into(),
            BaselineEntry {
                app_id: "org.example.widgets".into(),
                contract: sample_contract(),
            },
        );
        save_baseline(&path, &baseline).unwrap();
        assert!(path.is_file());
        assert_eq!(load_baseline(&path).unwrap(), baseline);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_baseline_file_is_rejected() {
        let dir = temp_dir("corrupt");
        let path = dir.join("openapi-contracts.json");
        std::fs::write(&path, b"{not valid json").unwrap();
        let err = load_baseline(&path).unwrap_err();
        assert!(err.contains("损坏"), "{err}");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
