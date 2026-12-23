//! 领域本体（Ontology）轻量图模型与软件物料清单（SBOM）生成器。
//!
//! 对应全蓝图规格 §3 与参考蓝图图 6/12：
//! - `OntologyGraph`：实体 / 有向关系注册、按类型检索、与影响面邻域遍历（供需求影响分析与垂直领域应用查询）
//! - `build_sbom`：基于构件/资产记录生成结构化 SPDX/CycloneDX 简化 SBOM 清单，供供应链安全审计使用

use crate::assets::AssetRecord;
use crate::ids::is_safe_id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OntologyEntity {
    pub id: String,
    pub kind: String,
    pub label: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OntologyRelation {
    pub from: String,
    pub relation: String,
    pub to: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct OntologyGraph {
    pub entities: BTreeMap<String, OntologyEntity>,
    pub relations: Vec<OntologyRelation>,
}

impl OntologyGraph {
    pub fn add_entity(&mut self, entity: OntologyEntity) -> Result<(), String> {
        if !is_safe_id(&entity.id, 64) {
            return Err(format!("非法本体实体 ID: {:?}", entity.id));
        }
        if !is_safe_id(&entity.kind, 48) {
            return Err(format!("非法本体实体类型: {:?}", entity.kind));
        }
        self.entities.insert(entity.id.clone(), entity);
        Ok(())
    }

    pub fn add_relation(&mut self, rel: OntologyRelation) -> Result<(), String> {
        if !self.entities.contains_key(&rel.from) {
            return Err(format!("源实体不存在: {}", rel.from));
        }
        if !self.entities.contains_key(&rel.to) {
            return Err(format!("目标实体不存在: {}", rel.to));
        }
        if !is_safe_id(&rel.relation, 48) {
            return Err(format!("非法关系类型: {:?}", rel.relation));
        }
        self.relations.push(rel);
        Ok(())
    }

    pub fn entities_of_kind(&self, kind: &str) -> Vec<&OntologyEntity> {
        self.entities.values().filter(|e| e.kind == kind).collect()
    }

    /// 沿出边做有界 BFS，返回受影响实体 ID（不含起点本身）。
    pub fn impact_closure(&self, start_id: &str, max_depth: usize) -> Vec<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start_id.to_string());
        queue.push_back((start_id.to_string(), 0usize));
        let mut out = Vec::new();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            for r in &self.relations {
                if r.from == cur && visited.insert(r.to.clone()) {
                    out.push(r.to.clone());
                    queue.push_back((r.to.clone(), depth + 1));
                }
            }
        }
        out
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SbomComponent {
    pub id: String,
    pub name: String,
    pub version: String,
    pub source_line: String,
    pub shared_verified: bool,
    pub tags: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SbomDocument {
    pub format: String,
    pub space_id: String,
    pub components: Vec<SbomComponent>,
}

/// 生成空间/应用级简化 SBOM（CycloneDX 语义字段），不含任何密钥或宿主机路径。
pub fn build_sbom(space_id: &str, assets: &[AssetRecord]) -> Result<SbomDocument, String> {
    if !is_safe_id(space_id, 64) {
        return Err(format!("非法空间 ID: {space_id:?}"));
    }
    let components = assets
        .iter()
        .map(|a| SbomComponent {
            id: a.id.clone(),
            name: a.name.clone(),
            version: a.version.clone(),
            source_line: a.source_line.clone(),
            shared_verified: a.shared_verified,
            tags: a.tags.clone(),
        })
        .collect();
    Ok(SbomDocument {
        format: "rongos-sbom-v1".into(),
        space_id: space_id.into(),
        components,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assets::AssetKind;

    #[test]
    fn ontology_tracks_entities_and_computes_impact_closure() {
        let mut g = OntologyGraph::default();
        for (id, kind, label) in [
            ("req-1", "requirement", "离线推理"),
            ("svc-gw", "service", "推理网关"),
            ("app-edge", "app", "边缘网关应用"),
        ] {
            g.add_entity(OntologyEntity {
                id: id.into(),
                kind: kind.into(),
                label: label.into(),
                attrs: BTreeMap::new(),
            })
            .unwrap();
        }
        g.add_relation(OntologyRelation {
            from: "req-1".into(),
            relation: "drives".into(),
            to: "svc-gw".into(),
        })
        .unwrap();
        g.add_relation(OntologyRelation {
            from: "svc-gw".into(),
            relation: "used-by".into(),
            to: "app-edge".into(),
        })
        .unwrap();
        assert_eq!(g.entities_of_kind("service").len(), 1);
        assert_eq!(g.impact_closure("req-1", 1), vec!["svc-gw"]);
        assert_eq!(g.impact_closure("req-1", 3), vec!["svc-gw", "app-edge"]);
        assert!(g
            .add_relation(OntologyRelation {
                from: "req-1".into(),
                relation: "drives".into(),
                to: "missing".into(),
            })
            .is_err());
    }

    #[test]
    fn sbom_captures_assets_without_host_paths() {
        let doc = build_sbom(
            "proj-a",
            &[AssetRecord {
                id: "biz-sensor".into(),
                kind: AssetKind::Component,
                name: "传感器".into(),
                version: "1.0.0".into(),
                rel_path: "components/biz-sensor".into(),
                source_line: "component".into(),
                space_id: String::new(),
                shared_verified: true,
                tags: vec!["iot".into()],
            }],
        )
        .unwrap();
        assert_eq!(doc.format, "rongos-sbom-v1");
        assert_eq!(doc.components.len(), 1);
        assert_eq!(doc.components[0].id, "biz-sensor");
        assert!(build_sbom("../bad", &[]).is_err());
    }
}
