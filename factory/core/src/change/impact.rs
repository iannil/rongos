//! 从同一 WAL 时点的持久记录构造上一版的扩展关系，不用标题、时间邻近或同名推测关联。
use super::*;
use crate::build::current_item;
use crate::design::BindingTarget;
use crate::wal::FactoryStateSnapshot;

pub(super) const UNRESOLVED: &str = "unresolved";
pub(super) const OBJECT_ID: &str = "impact_object_id";

// 对象 ID → 条目 ID → (需求集, 需求版本)。对象本身带组织和空间。
pub type RequirementPins = BTreeMap<String, BTreeMap<String, (String, u64)>>;

pub(crate) fn pin_items(
    requirements: &RequirementStore,
    org: &str,
    space: &str,
    items: &[String],
) -> BTreeMap<String, (String, u64)> {
    items
        .iter()
        .filter_map(|id| {
            let (set, _) = current_item(requirements, org, space, id)?;
            Some((id.clone(), (set.set_id.clone(), set.rev)))
        })
        .collect()
}

// 关联键与显示 ID 分开：同名设计、用例、提交不能共用出边。提交、版本标签是
// 不透明业务值，不要求它们满足本体实体的 64 字节安全 ID 约束。
fn link(graph: &mut OntologyGraph, from: &str, kind: &str, id: &str) -> Result<String, String> {
    let key = format!("impact.{}", graph.entities.len());
    graph.add_entity(OntologyEntity {
        id: key.clone(),
        kind: kind.into(),
        label: id.into(),
        attrs: BTreeMap::from([(OBJECT_ID.into(), id.into())]),
    })?;
    graph.add_relation(OntologyRelation {
        from: from.into(),
        relation: "impacts".into(),
        to: key.clone(),
    })?;
    Ok(key)
}

// 重放时不依赖当前成员文件，使用操作时点的空间树和持久归属。
fn owner_matches(
    state: &FactoryStateSnapshot,
    owner: &crate::knowledge::Owner,
    org: &str,
    space: &str,
) -> bool {
    owner.organization == org
        && owner.space_id == space
        && state.spaces.project_of(space) == Some(owner.project.as_str())
}

pub(crate) fn workflow_owner_matches(
    state: &FactoryStateSnapshot,
    org: &str,
    space: &str,
    id: &str,
) -> bool {
    state
        .knowledge
        .contexts
        .iter()
        .filter(|ctx| ctx.workflow_id.as_deref() == Some(id))
        .filter_map(|ctx| ctx.owner.as_ref())
        .all(|owner| owner_matches(state, owner, org, space))
}

fn ticket_matches(state: &FactoryStateSnapshot, org: &str, space: &str, id: &str) -> bool {
    !state.tickets.retired(id)
        && state
            .tickets
            .get(id)
            .is_some_and(|t| t.space_id == space && t.id == id)
        && state
            .knowledge
            .sources
            .get(id)
            .is_none_or(|owner| owner_matches(state, owner, org, space))
}

pub(crate) fn graph(
    state: &FactoryStateSnapshot,
    org: &str,
    set_id: &str,
    next_rev: u64,
) -> Result<OntologyGraph, String> {
    let mut graph = OntologyGraph::default();
    let Some(rev) = ChangeStore::prev_rev_of(&state.requirements, org, set_id, next_rev) else {
        return Ok(graph);
    };
    let prev = state
        .requirements
        .get(org, set_id, rev)
        .ok_or("上一版本不存在")?;
    let scope = |o: &str, s: &str| o == org && s == prev.space_id;
    let items: BTreeSet<_> = prev.items.iter().map(|i| i.item_id.as_str()).collect();
    for item in &items {
        graph.add_entity(OntologyEntity {
            id: (*item).into(),
            kind: KIND_REQUIREMENT_ITEM.into(),
            label: (*item).into(),
            attrs: BTreeMap::new(),
        })?;
    }
    let pinned = |pins: &RequirementPins, id: &str, item: &str| {
        pins.get(id)?
            .get(item)
            .map(|(set, r)| set == set_id && *r == rev)
    };
    let designs = &state.designs;
    let builds = &state.builds;
    let releases = &state.releases;
    // 显式需求绑定可独立于候选的初始引用，撤销的绑定不作为证据。
    let mut bound = BTreeSet::new();
    for b in designs
        .bindings
        .values()
        .filter(|b| scope(&b.organization, &b.space_id) && b.withdrawn.is_none())
    {
        let BindingTarget::Requirement { item_id } = &b.target else {
            continue;
        };
        if items.contains(item_id.as_str())
            && b.bound_version == rev.to_string()
            && designs
                .candidates
                .get(&b.candidate_id)
                .is_some_and(|c| scope(&c.organization, &c.space_id))
        {
            bound.insert((&b.candidate_id, item_id));
            link(&mut graph, item_id, KIND_DESIGN, &b.candidate_id)?;
        }
    }
    for candidate in designs
        .candidates
        .values()
        .filter(|c| scope(&c.organization, &c.space_id))
    {
        for (version, refs) in candidate
            .history
            .iter()
            .map(|h| (h.version, &h.requirement_items))
            .chain(std::iter::once((
                candidate.version,
                &candidate.requirement_items,
            )))
        {
            let key = format!("{}@{}", candidate.candidate_id, version);
            for item in refs {
                if !items.contains(item.as_str())
                    || bound.contains(&(&candidate.candidate_id, item))
                {
                    continue;
                }
                let kind = match pinned(&designs.requirement_pins, &key, item) {
                    Some(true) => KIND_DESIGN,
                    Some(false) => continue,
                    None => UNRESOLVED,
                };
                link(&mut graph, item, kind, &candidate.candidate_id)?;
            }
        }
    }
    for case in builds
        .cases
        .values()
        .filter(|c| scope(&c.organization, &c.space_id))
    {
        let item = &case.requirement_item_id;
        if items.contains(item.as_str())
            && ((case.set_id == set_id && case.rev == rev)
                || case
                    .bindings
                    .iter()
                    .any(|b| b.set_id == set_id && b.rev == rev && b.item_id == *item))
        {
            link(&mut graph, item, KIND_TEST, &case.case_id)?;
        }
    }
    // 只沿有版本的变更回查工作流、实际构建与合入提交；提议提交不代表已经构建或合入。
    let mut references: BTreeMap<_, Vec<&str>> = BTreeMap::new();
    for change in builds
        .changes
        .values()
        .filter(|c| scope(&c.organization, &c.space_id))
    {
        for item in change
            .requirement_items
            .iter()
            .filter(|i| items.contains(i.as_str()))
        {
            match pinned(&builds.requirement_pins, &change.change_id, item) {
                Some(false) => continue,
                None => {
                    link(&mut graph, item, UNRESOLVED, &change.proposed_commit)?;
                    continue;
                }
                Some(true) => {}
            }
            if let Some(context) = builds
                .contexts
                .get(&change.context_id)
                .filter(|c| scope(&c.organization, &c.space_id))
            {
                if let crate::build::WorkRef::WorkItem { id } = &context.work {
                    if state
                        .workflows
                        .get(id)
                        .is_some_and(|w| w.id == *id && w.space_id == prev.space_id)
                        && workflow_owner_matches(state, org, &prev.space_id, id)
                    {
                        link(&mut graph, item, "work_item", id)?;
                    }
                }
            }
            for version in change
                .history
                .iter()
                .map(|h| h.version)
                .chain(std::iter::once(change.version))
            {
                references
                    .entry((&change.change_id, version))
                    .or_default()
                    .push(item);
            }
        }
    }
    for merge in builds
        .merges
        .values()
        .filter(|m| scope(&m.organization, &m.space_id))
    {
        if let Some(items) = references.get(&(&merge.change_id, merge.change_version)) {
            for item in items {
                link(&mut graph, item, KIND_COMMIT, &merge.commit_id)?;
            }
        }
    }
    let mut build_nodes = BTreeMap::new();
    for build in builds
        .builds
        .values()
        .filter(|b| scope(&b.organization, &b.space_id))
    {
        let Some(items) = references.get(&(&build.change_id, build.change_version)) else {
            continue;
        };
        let commit = link(&mut graph, items[0], KIND_COMMIT, &build.commit_id)?;
        for item in &items[1..] {
            graph.add_relation(OntologyRelation {
                from: (*item).into(),
                relation: "impacts".into(),
                to: commit.clone(),
            })?;
        }
        let node = link(&mut graph, &commit, "build", &build.build_id)?;
        if builds
            .projects
            .get(&build.project_id)
            .is_some_and(|p| scope(&p.organization, &p.space_id))
        {
            link(&mut graph, &node, "project", &build.project_id)?;
        }
        build_nodes.insert(&build.build_id, (node, &build.artifact_digest));
    }
    for failure in releases
        .failures
        .values()
        .filter(|f| scope(&f.organization, &f.space_id))
    {
        let Some((build, _)) = build_nodes.get(&failure.build_id) else {
            continue;
        };
        let Some(handoff) = releases.handoff_of(&failure.failure_id) else {
            continue;
        };
        if !scope(&handoff.organization, &handoff.space_id)
            || handoff.failure_id != failure.failure_id
        {
            continue;
        }
        let node = link(&mut graph, build, "failure", &failure.failure_id)?;
        if ticket_matches(state, org, &prev.space_id, &handoff.ticket_id) {
            link(&mut graph, &node, KIND_TICKET, &handoff.ticket_id)?;
        }
    }
    for release in releases
        .releases
        .values()
        .filter(|r| scope(&r.organization, &r.space_id))
    {
        // 只信任发布时实核的构建，不从历史晋升或同摘要推导确定归属。
        let decision = releases.release_builds.get(&release.release_id);
        let verified = decision.and_then(|id| builds.builds.get(id)).filter(|build| {
            scope(&build.organization, &build.space_id)
                && build.artifact_digest == release.artifact_digest
                && decision == Some(&build.build_id)
        });
        let Some(verified) = verified else {
            // 无决策证据时同域同摘要只界定潜在影响，不连版本或事件工单。
            for (id, (node, digest)) in &build_nodes {
                if *digest == &release.artifact_digest && builds.builds[*id].at_ms <= release.at_ms {
                    link(&mut graph, node, UNRESOLVED, &release.release_id)?;
                }
            }
            continue;
        };
        let Some((build, _)) = build_nodes.get(&verified.build_id) else {
            continue;
        };
        let node = link(&mut graph, build, KIND_RELEASE, &release.release_id)?;
        link(&mut graph, &node, "release_version", &release.version_label)?;
        for event in
            state.incidents.incidents.values().filter(|e| {
                scope(&e.organization, &e.space_id) && e.release_id == release.release_id
            })
        {
            if ticket_matches(state, org, &prev.space_id, &event.ticket_id) {
                link(&mut graph, &node, KIND_TICKET, &event.ticket_id)?;
            }
        }
    }
    Ok(graph)
}

// 落地对象保留原始 ID。除需求起点外，扩展节点重名时同时改写两端，防止借用其它对象的出边。
pub(super) fn merge(base: &mut OntologyGraph, extra: &OntologyGraph) -> Result<(), String> {
    let mut renamed = BTreeMap::new();
    let mut serial = 0usize;
    for original in extra.entities.values() {
        let mut entity = original.clone();
        if let Some(existing) = base.entities.get(&entity.id) {
            if existing.kind == KIND_REQUIREMENT_ITEM && entity.kind == KIND_REQUIREMENT_ITEM {
                continue;
            }
            loop {
                serial += 1;
                let key = format!("extra.{serial}");
                if !base.entities.contains_key(&key) && !extra.entities.contains_key(&key) {
                    entity
                        .attrs
                        .entry(OBJECT_ID.into())
                        .or_insert_with(|| original.id.clone());
                    renamed.insert(original.id.clone(), key.clone());
                    entity.id = key;
                    break;
                }
            }
        }
        base.add_entity(entity)?;
    }
    for edge in &extra.relations {
        base.add_relation(OntologyRelation {
            from: renamed.get(&edge.from).unwrap_or(&edge.from).clone(),
            to: renamed.get(&edge.to).unwrap_or(&edge.to).clone(),
            relation: edge.relation.clone(),
        })?;
    }
    Ok(())
}
