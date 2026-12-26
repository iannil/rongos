//! 共享资源库目录（A2）：
//! 统一纳管五类公共资产：工具集 / 构件库 / 代码库 / 知识库 / 数据集，
//! 支持关键词/标签检索与「分厂资产经质量验证回流总厂」晋升机制。

use serde::{Deserialize, Serialize};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Toolkit,
    Component,
    CodeRepo,
    Knowledge,
    Dataset,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssetRecord {
    pub id: String,
    pub kind: AssetKind,
    pub name: String,
    pub version: String,
    /// 相对 RONGOS_SHARED_ROOT 的子路径（用于 ro_mounts 只读挂载）
    pub rel_path: String,
    /// 来源产线："main"（总厂）或 "embedded" / "component"（分厂）
    pub source_line: String,
    /// 空间归属（05.2 空间反查）：资产所属空间；空串表示未挂空间的存量资产
    /// （不参与目录过滤与成员校验）
    #[serde(default)]
    pub space_id: String,
    /// 是否已通过总厂「组件集成及共享 + 集成质量验证」晋升为公共资产
    #[serde(default)]
    pub shared_verified: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AssetCatalog {
    /// 裸 ID 永久指向首条登记，旧计划和旧快照不随新版漂移。
    pub assets: BTreeMap<String, AssetRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    versions: BTreeMap<String, AssetRecord>,
}

impl AssetCatalog {
    pub fn records(&self) -> impl Iterator<Item = &AssetRecord> {
        self.assets.values().chain(self.versions.values())
    }

    /// 只接受已登记的裸 ID 或精确 id@version；不得退回其它版本或把选择器当成路径。
    pub fn selected(&self, selector: &str) -> Option<&AssetRecord> {
        let Some((id, version)) = selector.split_once('@') else {
            return self.assets.get(selector).filter(|a| a.id == selector);
        };
        let first = self.assets.get(id).filter(|a| a.id == id)?;
        if first.version == version {
            return Some(first);
        }
        self.versions.get(selector).filter(|a| {
            a.id == id && a.version == version && a.kind == AssetKind::Component
                && first.kind == a.kind && !a.space_id.is_empty() && a.space_id == first.space_id
        })
    }

    pub fn has_multiple(&self, id: &str) -> bool {
        self.versions.values().any(|a| a.id == id)
    }

    pub fn register(&mut self, mut asset: AssetRecord) -> Result<(), String> {
        if !is_safe_id(&asset.id, 64) {
            return Err(format!("非法资产 ID: {:?}", asset.id));
        }
        if !is_safe_version(&asset.version, 32) {
            return Err(format!("非法资产版本: {:?}", asset.version));
        }
        if !is_safe_rel_path(&asset.rel_path, 8) {
            return Err(format!("非法共享资产相对路径: {:?}", asset.rel_path));
        }
        if !asset.space_id.is_empty() && !is_safe_id(&asset.space_id, 48) {
            return Err(format!("非法空间 ID: {:?}", asset.space_id));
        }
        // 是否已晋升只能由 `promote` 决定，注册时一律为未晋升
        asset.shared_verified = false;
        if let Some(first) = self.assets.get(&asset.id) {
            let key = crate::market::version_key(&asset.id, &asset.version);
            if asset.kind != AssetKind::Component || first.kind != asset.kind
                || asset.space_id.is_empty() || first.space_id != asset.space_id
                || first.version == asset.version || self.versions.contains_key(&key)
            {
                return Err(format!("资产已存在或构件归属不一致: {key}"));
            }
            if self.records().any(|a| a.id == asset.id && a.rel_path == asset.rel_path) {
                return Err(format!("不同版本不得共用目录: {key}"));
            }
            self.versions.insert(key, asset);
        } else {
            self.assets.insert(asset.id.clone(), asset);
        }
        Ok(())
    }

    /// 分厂资产经质量验证后晋升为总厂公共资产（公共资产复用回流）
    pub fn promote(&mut self, id: &str) -> Result<&AssetRecord, String> {
        let rec = self
            .assets
            .get_mut(id)
            .ok_or_else(|| format!("资产不存在: {id}"))?;
        rec.shared_verified = true;
        Ok(rec)
    }

    pub fn search(
        &self,
        kind: Option<AssetKind>,
        keyword: Option<&str>,
        verified_only: bool,
    ) -> Vec<&AssetRecord> {
        let kw = keyword.map(|s| s.to_lowercase());
        self.records()
            .filter(|a| kind.map(|k| a.kind == k).unwrap_or(true))
            .filter(|a| !verified_only || a.shared_verified)
            .filter(|a| match &kw {
                None => true,
                Some(q) if q.is_empty() => true,
                Some(q) => {
                    a.id.to_lowercase().contains(q)
                        || a.name.to_lowercase().contains(q)
                        || a.tags.iter().any(|t| t.to_lowercase().contains(q))
                }
            })
            .collect()
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)
    }

    pub fn load(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(std::io::Error::other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_search_and_promote_branch_asset() {
        let mut cat = AssetCatalog::default();
        // 拒绝越界路径
        assert!(cat
            .register(AssetRecord {
                id: "bad".into(),
                kind: AssetKind::Component,
                name: "bad".into(),
                version: "0.1.0".into(),
                rel_path: "../etc".into(),
                source_line: "embedded".into(),
                space_id: String::new(),
                shared_verified: false,
                tags: vec![],
            })
            .is_err());

        cat.register(AssetRecord {
            id: "comp-uart-driver".into(),
            kind: AssetKind::Component,
            name: "ARM64 UART 驱动构件".into(),
            version: "1.0.0".into(),
            rel_path: "components/uart-driver".into(),
            source_line: "embedded".into(),
            space_id: String::new(),
            shared_verified: false,
            tags: vec!["arm64".into(), "embedded".into()],
        })
        .unwrap();

        assert!(cat.search(Some(AssetKind::Component), Some("uart"), true).is_empty());
        cat.promote("comp-uart-driver").unwrap();
        let found = cat.search(Some(AssetKind::Component), Some("uart"), true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "comp-uart-driver");
    }

    #[test]
    fn register_rejects_unsafe_fields_duplicates_and_self_verification() {
        let mut cat = AssetCatalog::default();
        let rec = |id: &str, version: &str, rel_path: &str| AssetRecord {
            id: id.into(),
            kind: AssetKind::Component,
            name: "n".into(),
            version: version.into(),
            rel_path: rel_path.into(),
            source_line: "component".into(),
            space_id: String::new(),
            shared_verified: true,
            tags: vec![],
        };
        for (id, version, rel) in [
            ("a\"b", "1.0.0", "components/a"),
            ("a/b", "1.0.0", "components/a"),
            ("..", "1.0.0", "components/a"),
            ("comp-a", "1..0", "components/a"),
            ("comp-a", "1 0", "components/a"),
            ("comp-a", "1.0.0", "../etc"),
            ("comp-a", "1.0.0", "/abs"),
            ("comp-a", "1.0.0", "components/../a"),
            ("comp-a", "1.0.0", ""),
        ] {
            assert!(
                cat.register(rec(id, version, rel)).is_err(),
                "应拒绝: {id:?} {version:?} {rel:?}"
            );
            assert!(cat.assets.is_empty(), "被拒的记录不得入库: {id:?}");
        }

        cat.register(rec("comp-a", "1.0.0", "components/comp-a")).unwrap();
        assert!(!cat.assets["comp-a"].shared_verified, "注册不得自封已晋升");
        assert!(cat.register(rec("comp-a", "1.0.0", "components/comp-a")).is_err(), "重复 ID 必须被拒");
        assert_eq!(cat.assets.len(), 1);
        assert!(cat.promote("comp-a").unwrap().shared_verified);
    }
}
