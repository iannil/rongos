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

    /// 实体是否有出边（截断边界判定：边界上仍有出边 = 影响可能继续外溢，无法核实）。
    fn has_out_edges(&self, id: &str) -> bool {
        self.relations.iter().any(|r| r.from == id)
    }

    /// 带截断标记的影响闭包（06.3）：
    /// - `known`：深度 < max_depth 的可达对象（影响已知，并入受影响清单）；
    /// - `unknown`：恰在 max_depth 边界上的可达对象中仍有出边者——其下游未被探索，
    ///   影响范围无法核实，标为**影响未知**（单列，不并入 known）；
    /// - 边界上的叶子实体（无出边）没有东西被截断，仍归 known；
    /// - `known ∪ unknown` 与 `impact_closure` 的输出按集合相等（既有口径不回归）。
    ///
    /// 保守口径（fail-closed）：边界实体只要还有任何出边就按影响未知处理——即使该
    /// 出边指向已访问实体，也不据此把边界实体降级为已知（判定不依赖遍历顺序）。
    pub fn impact_closure_marked(&self, start_id: &str, max_depth: usize) -> MarkedClosure {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        visited.insert(start_id.to_string());
        queue.push_back((start_id.to_string(), 0usize));
        let mut marked = MarkedClosure::default();
        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }
            for r in &self.relations {
                if r.from == cur && visited.insert(r.to.clone()) {
                    if depth + 1 == max_depth && self.has_out_edges(&r.to) {
                        // 截断边界：该实体的下游未探索 → 影响未知（单列）
                        marked.unknown.push(r.to.clone());
                    } else {
                        marked.known.push(r.to.clone());
                    }
                    queue.push_back((r.to.clone(), depth + 1));
                }
            }
        }
        marked.truncated = !marked.unknown.is_empty();
        marked
    }
}

/// 带截断标记的影响闭包结果（06.3）：影响已知 / 影响未知单列 + 是否发生截断。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct MarkedClosure {
    /// 影响已知的可达对象 ID（深度 < max_depth，或边界上的叶子实体）
    pub known: Vec<String>,
    /// 影响未知的可达对象 ID（恰在 max_depth 边界上且仍有出边；单列不并入 known）
    pub unknown: Vec<String>,
    /// 是否发生深度截断（unknown 非空）
    pub truncated: bool,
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
    fn marked_closure_single_lists_boundary_as_unknown() {
        let mut g = OntologyGraph::default();
        // 链：req-1 → svc → app → edge（四层）+ svc 的叶子下游 svc-log
        for (id, kind) in [
            ("req-1", "requirement"),
            ("svc", "service"),
            ("app", "app"),
            ("edge", "device"),
            ("svc-log", "log"),
        ] {
            g.add_entity(OntologyEntity {
                id: id.into(),
                kind: kind.into(),
                label: id.into(),
                attrs: BTreeMap::new(),
            })
            .unwrap();
        }
        for (from, to) in [("req-1", "svc"), ("svc", "app"), ("app", "edge"), ("svc", "svc-log")] {
            g.add_relation(OntologyRelation { from: from.into(), relation: "drives".into(), to: to.into() })
                .unwrap();
        }

        // max_depth=2：svc（深度 1）已知；app（深度 2）在边界上且有出边 → 影响未知单列；
        // svc-log（深度 2）在边界上但是叶子 → 已知；edge 不可达。
        let m = g.impact_closure_marked("req-1", 2);
        assert_eq!(m.known, vec!["svc", "svc-log"], "{m:?}");
        assert_eq!(m.unknown, vec!["app"], "{m:?}");
        assert!(m.truncated);

        // 深度盖过全图：无截断，全部已知
        let full = g.impact_closure_marked("req-1", 10);
        assert!(full.unknown.is_empty() && !full.truncated);
        assert_eq!(full.known, g.impact_closure("req-1", 10), "无截断时与既有闭包一致");

        // 口径不回归：known ∪ unknown 与 impact_closure(max_depth) 按集合相等
        for depth in [0usize, 1, 2, 3, 4] {
            let m = g.impact_closure_marked("req-1", depth);
            let mut merged = m.known.clone();
            merged.extend(m.unknown.iter().cloned());
            merged.sort();
            let mut plain = g.impact_closure("req-1", depth);
            plain.sort();
            assert_eq!(merged, plain, "depth={depth}");
            assert_eq!(m.truncated, !m.unknown.is_empty());
        }

        // 深度 0：什么都不可达；不存在的起点：空结果
        assert!(g.impact_closure_marked("req-1", 0).known.is_empty());
        assert!(g.impact_closure_marked("missing", 3).known.is_empty());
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
