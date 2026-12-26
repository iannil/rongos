//! 多级空间模型：部门空间 (Department) → 项目空间 (Project) → 版本空间 (Release)，
//! 外加挂在三级任一层之下的自定义空间 (Custom，受控视图)。
//! 遵循 0 感知 min 封顶语义（与 agentd inherit=true 一致）与原子落盘纪律。

use abi::Quota;
use crate::ids::is_safe_id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SpaceKind {
    Department,
    Project,
    Release,
    /// 自定义空间（受控视图）：只能挂部门、项目或版本空间之下，
    /// 预算归属沿树回溯到部门根，不得绕开三级预算上限。
    Custom,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Space {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub kind: SpaceKind,
    #[serde(default = "Quota::unspecified")]
    pub quota: Quota,
    /// 共享资源库子目录名称（挂载自 RONGOS_SHARED_ROOT/<asset> → /mnt/rongos/<asset>）
    #[serde(default)]
    pub shared_assets: Vec<String>,
    /// 允许使用的工具槽位白名单（空表示不额外限制）
    #[serde(default)]
    pub allowed_slots: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct SpaceStore {
    pub spaces: BTreeMap<String, Space>,
}

fn min_nonzero_u32(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

fn min_nonzero_u64(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

pub fn cap_quota(parent: &Quota, child: &Quota) -> Quota {
    Quota {
        cpu_ms: min_nonzero_u32(parent.cpu_ms, child.cpu_ms),
        mem_bytes: min_nonzero_u64(parent.mem_bytes, child.mem_bytes),
        wall_ms: min_nonzero_u64(parent.wall_ms, child.wall_ms),
        tokens: min_nonzero_u64(parent.tokens, child.tokens),
        pids_max: min_nonzero_u32(parent.pids_max, child.pids_max),
        disk_bytes: min_nonzero_u64(parent.disk_bytes, child.disk_bytes),
    }
}

impl SpaceStore {
    pub fn create(&mut self, space: Space) -> Result<(), String> {
        if !is_safe_id(&space.id, 48) {
            return Err(format!("非法空间 ID: {:?}", space.id));
        }
        if self.spaces.contains_key(&space.id) {
            return Err(format!("空间已存在: {}", space.id));
        }
        for asset in &space.shared_assets {
            if !is_safe_id(asset, 48) {
                return Err(format!("非法共享资产名: {asset:?}"));
            }
        }
        match (space.kind, &space.parent_id) {
            (SpaceKind::Department, None) => {}
            (SpaceKind::Department, Some(_)) => {
                return Err("部门空间不能指定父空间".into());
            }
            (SpaceKind::Project, Some(pid)) => {
                let p = self
                    .spaces
                    .get(pid)
                    .ok_or_else(|| format!("父部门空间不存在: {pid}"))?;
                if p.kind != SpaceKind::Department {
                    return Err(format!("项目空间的父空间必须是部门空间，当前为 {:?}", p.kind));
                }
            }
            (SpaceKind::Release, Some(pid)) => {
                let p = self
                    .spaces
                    .get(pid)
                    .ok_or_else(|| format!("父项目空间不存在: {pid}"))?;
                if p.kind != SpaceKind::Project {
                    return Err(format!("版本空间的父空间必须是项目空间，当前为 {:?}", p.kind));
                }
            }
            (SpaceKind::Custom, Some(pid)) => {
                let p = self
                    .spaces
                    .get(pid)
                    .ok_or_else(|| format!("父空间不存在: {pid}"))?;
                match p.kind {
                    SpaceKind::Department | SpaceKind::Project | SpaceKind::Release => {}
                    SpaceKind::Custom => {
                        return Err("自定义空间不能再挂自定义空间，只能挂部门、项目或版本空间".into());
                    }
                }
            }
            (kind, None) => {
                return Err(format!("{kind:?} 空间必须指定父空间"));
            }
        }
        self.spaces.insert(space.id.clone(), space);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Space> {
        self.spaces.get(id)
    }

    pub fn list(&self) -> Vec<&Space> {
        self.spaces.values().collect()
    }

    /// 返回从根（部门）到当前空间的祖先链（含自身）
    pub fn lineage(&self, id: &str) -> Result<Vec<&Space>, String> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        let mut seen = BTreeSet::new();
        while let Some(cid) = cur {
            if !seen.insert(cid) {
                return Err(format!("检测到空间循环引用: {cid}"));
            }
            let sp = self
                .spaces
                .get(cid)
                .ok_or_else(|| format!("空间不存在: {cid}"))?;
            chain.push(sp);
            cur = sp.parent_id.as_deref();
        }
        chain.reverse();
        Ok(chain)
    }

    /// 版本或自定义空间可在别的项目同名重建，消费证据必须固定当时的项目祖先。
    pub fn project_of(&self, space: &str) -> Option<&str> {
        self.lineage(space).ok()?.into_iter().find(|s| s.kind == SpaceKind::Project).map(|s| s.id.as_str())
    }

    /// 沿 部门 → 项目 → 版本 逐级做 0 感知 min 配额封顶
    pub fn effective_quota(&self, id: &str) -> Result<Quota, String> {
        let chain = self.lineage(id)?;
        let mut q = Quota::unspecified();
        for sp in chain {
            q = cap_quota(&q, &sp.quota);
        }
        Ok(q)
    }

    /// 空间所属的部门空间（祖先链的根）
    pub fn department_of(&self, id: &str) -> Result<String, String> {
        let chain = self.lineage(id)?;
        Ok(chain[0].id.clone())
    }

    /// 合并祖先链上声明的全部只读共享资产（保序去重）
    pub fn effective_shared_assets(&self, id: &str) -> Result<Vec<String>, String> {
        let chain = self.lineage(id)?;
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for sp in chain {
            for asset in &sp.shared_assets {
                if seen.insert(asset.clone()) {
                    out.push(asset.clone());
                }
            }
        }
        Ok(out)
    }

    /// 沿祖先链收窄工具槽位白名单：父级非空时与子级取交集
    pub fn effective_allowed_slots(&self, id: &str) -> Result<Option<BTreeSet<String>>, String> {
        let chain = self.lineage(id)?;
        let mut current: Option<BTreeSet<String>> = None;
        for sp in chain {
            if sp.allowed_slots.is_empty() {
                continue;
            }
            let set: BTreeSet<String> = sp.allowed_slots.iter().cloned().collect();
            current = Some(match current {
                None => set,
                Some(prev) => prev.intersection(&set).cloned().collect(),
            });
        }
        Ok(current)
    }

    /// 原子落盘（tmp + sync_all + rename）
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

    fn mk_space(id: &str, parent: Option<&str>, kind: SpaceKind, tokens: u64) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: parent.map(Into::into),
            kind,
            quota: Quota { tokens, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    #[test]
    fn three_tier_space_quota_capping_and_hierarchy() {
        let mut store = SpaceStore::default();
        let mut dept = mk_space("dept-rd", None, SpaceKind::Department, 100_000);
        dept.quota.cpu_ms = 2000;
        dept.shared_assets = vec!["standards".into()];
        dept.allowed_slots = vec!["scm.git".into(), "kb.docs".into(), "ci.build".into()];
        store.create(dept).unwrap();

        let mut proj = mk_space("proj-os", Some("dept-rd"), SpaceKind::Project, 50_000);
        proj.quota.cpu_ms = 4000; // 高于部门上限，应被封顶为 2000
        proj.shared_assets = vec!["components".into()];
        proj.allowed_slots = vec!["scm.git".into(), "ci.build".into(), "ops.deploy".into()];
        store.create(proj).unwrap();

        let rel = mk_space("rel-v0.4", Some("proj-os"), SpaceKind::Release, 80_000);
        store.create(rel).unwrap();

        let eff = store.effective_quota("rel-v0.4").unwrap();
        assert_eq!(eff.tokens, 50_000, "100k -> 50k -> 80k 封顶为 50k");
        assert_eq!(eff.cpu_ms, 2000, "2000 -> 4000 -> 0 封顶为 2000");

        let assets = store.effective_shared_assets("rel-v0.4").unwrap();
        assert_eq!(assets, vec!["standards".to_string(), "components".to_string()]);

        let slots = store.effective_allowed_slots("rel-v0.4").unwrap().unwrap();
        assert!(slots.contains("scm.git"));
        assert!(slots.contains("ci.build"));
        assert!(!slots.contains("ops.deploy"), "超出部门白名单的槽位必须被裁剪");

        // 跨级创建（Release 直接挂 Department）必须被拒绝
        let bad = mk_space("rel-bad", Some("dept-rd"), SpaceKind::Release, 1000);
        assert!(store.create(bad).is_err());
    }

    #[test]
    fn space_store_atomic_roundtrip() {
        let dir = std::env::temp_dir().join(format!("rongos-space-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("spaces.json");

        let mut store = SpaceStore::default();
        store.create(mk_space("dept-a", None, SpaceKind::Department, 1000)).unwrap();
        store.save(&path).unwrap();

        let loaded = SpaceStore::load(&path).unwrap();
        assert_eq!(loaded, store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn space_ids_and_shared_asset_names_reject_traversal() {
        for bad in ["..", ".", "a/b", "a..b", "A", "a b", "a\"b"] {
            // 每次迭代新建一个 store：共享资产名断言不能靠「空间已存在」通过
            let mut store = SpaceStore::default();
            assert!(
                store.create(mk_space(bad, None, SpaceKind::Department, 1000)).is_err(),
                "应拒绝空间 ID: {bad:?}"
            );
            let mut sp = mk_space("dept-ok", None, SpaceKind::Department, 1000);
            sp.shared_assets = vec![bad.into()];
            assert!(store.create(sp).is_err(), "应拒绝共享资产名: {bad:?}");
        }
        let mut store = SpaceStore::default();
        assert!(store.create(mk_space("dept-ok", None, SpaceKind::Department, 1000)).is_ok());
    }

    /// 场景 1.01 回归钉住：三级层级 + 子级提高预算被限制 + 越权选工具被裁剪
    #[test]
    fn scenario_1_01_child_cannot_raise_budget_or_widen_tools() {
        let mut store = SpaceStore::default();
        let mut dept = mk_space("dept", None, SpaceKind::Department, 100);
        dept.allowed_slots = vec!["scm.git".into(), "kb.docs".into()];
        store.create(dept).unwrap();

        let mut proj = mk_space("proj", Some("dept"), SpaceKind::Project, 500); // 抬高预算
        proj.allowed_slots = vec!["scm.git".into(), "ops.deploy".into()];
        store.create(proj).unwrap();

        let mut rel = mk_space("rel", Some("proj"), SpaceKind::Release, 900); // 再抬高
        rel.allowed_slots = vec!["scm.git".into(), "ci.build".into()];
        store.create(rel).unwrap();

        assert_eq!(store.effective_quota("rel").unwrap().tokens, 100, "子级抬高预算被压回部门上限");
        assert_eq!(
            store.effective_allowed_slots("rel").unwrap().unwrap(),
            BTreeSet::from(["scm.git".to_string()]),
            "越权工具槽位被裁剪"
        );
        // 跨级挂靠（版本直接挂部门）必须被拒绝
        assert!(store.create(mk_space("bad", Some("dept"), SpaceKind::Release, 1)).is_err());
    }

    #[test]
    fn custom_spaces_attach_under_any_tier_only() {
        let mut store = SpaceStore::default();
        let mut dept = mk_space("dept", None, SpaceKind::Department, 100_000);
        dept.allowed_slots = vec!["scm.git".into()];
        store.create(dept).unwrap();
        let mut proj = mk_space("proj", Some("dept"), SpaceKind::Project, 50_000);
        proj.allowed_slots = vec!["scm.git".into(), "ci.build".into()];
        store.create(proj).unwrap();
        let mut rel = mk_space("rel", Some("proj"), SpaceKind::Release, 30_000);
        rel.allowed_slots = vec!["scm.git".into(), "ci.build".into(), "ops.deploy".into()];
        store.create(rel).unwrap();

        let mut view = mk_space("view-rel", Some("rel"), SpaceKind::Custom, 999_999);
        view.allowed_slots = vec!["scm.git".into(), "ops.deploy".into(), "kb.docs".into()];
        store.create(view).unwrap();
        store.create(mk_space("view-proj", Some("proj"), SpaceKind::Custom, 1)).unwrap();
        store.create(mk_space("view-dept", Some("dept"), SpaceKind::Custom, 1)).unwrap();

        // 自定义空间只能挂三级之下；不能自成父级，也不能没有父级
        assert!(store.create(mk_space("view-nested", Some("view-rel"), SpaceKind::Custom, 1)).is_err());
        assert!(store.create(mk_space("view-orphan", None, SpaceKind::Custom, 1)).is_err());

        // 视图不能抬高预算，也不能放宽祖先的槽位白名单
        assert_eq!(store.effective_quota("view-rel").unwrap().tokens, 30_000);
        assert_eq!(
            store.effective_allowed_slots("view-rel").unwrap().unwrap(),
            BTreeSet::from(["scm.git".to_string()])
        );
        // 预算归属沿树回溯到部门根
        assert_eq!(store.department_of("view-rel").unwrap(), "dept");
        assert_eq!(store.department_of("view-dept").unwrap(), "dept");
    }
}
