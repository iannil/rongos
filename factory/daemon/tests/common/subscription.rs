use super::*;
use factory_core::workflow_event::EventLogEntry;

fn authorize(dir: &TestDir, org: &str, space: &str) {
    std::fs::write(
        dir.0.join("members.toml"),
        format!(
            r#"[[organization]]
id = "{org}"
departments = ["dept"]
[[membership]]
organization = "{org}"
space = "{space}"
principal = "ops"
post = "ops"
not_before = 0
policy_version = 2
"#
        ),
    )
    .unwrap();
}

fn register(s: &mut Service, suffix: &str, kind: &str, parent: &str) {
    let space = format!("proj-{suffix}");
    let spec = json!({"SpaceCreate":{"id":space,"name":space,"kind":kind,"parent_id":parent}});
    ok(root(s, serde_json::from_value(spec).unwrap()));
    let mut t = s.templates.get("line-a", "1.0.0").unwrap().clone();
    t.id = format!("line-{suffix}");
    t.space_id = space;
    assert!(matches!(root(s, Req::TemplateRegister(t)), Resp::Template(_)));
}

fn pull(s: &mut Service, uid: u32, after: u64, limit: u32) -> (Vec<EventLogEntry>, u64) {
    let resp = s.handle_uds(caller(uid), Req::WorkflowEventPull { after, limit });
    let Resp::EventLog { entries, next_cursor } = resp else { panic!("{resp:?}") };
    (entries, next_cursor)
}

fn prune(s: &mut Service, cursor: u64) {
    let resp = root(s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor });
    assert!(matches!(resp, Resp::EventRetention { watermark } if watermark == cursor));
}

#[test]
fn rebuilt_department_custom_delivers_both_paths_without_becoming_a_sample() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    authorize(&dir, "alpha", "dept");
    register(&mut s, "x", "custom", "dept");
    commit(&mut s, "x", "old");
    assert_eq!(pull(&mut s, 1001, 2, 1).1, 3);
    ok(root(&mut s, Req::SpaceArchive { space_id: "proj-x".into() }));
    register(&mut s, "x", "custom", "dept");
    let start = Req::TemplateInstanceStart {
        instance_id: "internal".into(),
        template_id: "line-x".into(),
        version: "1.0.0".into(),
    };
    assert!(matches!(root(&mut s, start), Resp::TemplateInstance(_)));
    let done = Req::TemplateNodeComplete { instance_id: "internal".into(), step_id: "check".into() };
    assert!(matches!(root(&mut s, done), Resp::TemplateInstance(_)));
    commit_after(&mut s, "x", "external", Some("internal-check-1"));
    let check = |s: &mut Service| {
        let (first, cursor) = pull(s, 1001, 3, 1);
        assert_eq!((first.len(), cursor), (1, 4));
        assert_eq!(first[0].event.event_id, "internal-check-1");
        let (second, cursor) = pull(s, 1001, cursor, 1);
        assert_eq!((second.len(), cursor), (1, 5));
        assert_eq!(second[0].event.event_id, "external");
        assert_eq!(second[0].event.causal_id.as_deref(), Some("internal-check-1"));
        assert_eq!(pull(s, 1001, cursor, 1), (vec![], 5));
    };
    check(&mut s);
    let live = s.events.clone();
    drop(s);
    let mut s = dir.open();
    assert_eq!(s.events, live);
    check(&mut s);
    for id in ["internal-check-1", "external"] {
        denied(root(&mut s, record(&input(id, true))));
        assert_eq!(dashboard(&mut s, json!({"event_id":id}))["live"]["retained"], 0);
    }
    prune(&mut s, 4);
    let pruned = s.events.clone();
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let mut s = dir.open();
    assert_eq!(s.events, pruned);
    assert_eq!(pull(&mut s, 1001, 4, 1).0[0].event.causal_id.as_deref(), Some("internal-check-1"));
    // 同一个直属空间，缺证的旧快照不能借重建后的树补证。
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old["events"].as_object_mut().unwrap().remove("projects");
    s.wal.compact(&serde_json::from_value(old).unwrap()).unwrap();
    drop(s);
    let mut s = dir.open();
    assert_eq!(pull(&mut s, 1001, 4, 1), (vec![], 4));
    commit_after(&mut s, "x", "latest", Some("external"));
    let (visible, cursor) = pull(&mut s, 1001, 4, 1);
    assert_eq!((visible.len(), cursor), (1, 6));
    assert_eq!(visible[0].event.causal_id, None);
    authorize(&dir, "alpha", "proj-a");
    assert_eq!(pull(&mut s, 1001, 4, 1), (vec![], 4));
    authorize(&dir, "beta", "dept");
    assert_eq!(pull(&mut s, 1001, 4, 1), (vec![], 4));
    assert_eq!(pull(&mut s, 0, 4, 1).0[0].event.causal_id.as_deref(), Some("internal-check-1"));
}

#[test]
fn pruned_predecessors_require_the_original_release_and_current_permission() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    register(&mut s, "r", "release", "proj-a");
    register(&mut s, "s", "release", "proj-a");
    commit(&mut s, "r", "same");
    commit(&mut s, "s", "sibling");
    commit_after(&mut s, "r", "first", Some("same"));
    commit_after(&mut s, "r", "second", Some("sibling"));
    authorize(&dir, "alpha", "proj-r");
    let check = |s: &mut Service| {
        let (rows, cursor) = pull(s, 1001, 4, 64);
        assert_eq!((rows.len(), cursor), (2, 6));
        assert_eq!(rows[0].event.causal_id.as_deref(), Some("same"));
        assert_eq!(rows[1].event.causal_id, None);
    };
    check(&mut s);
    prune(&mut s, 4);
    check(&mut s);
    drop(s);
    let mut s = dir.open();
    check(&mut s);
    authorize(&dir, "alpha", "proj-a");
    assert_eq!(pull(&mut s, 1001, 4, 64).0[1].event.causal_id.as_deref(), Some("sibling"));
    authorize(&dir, "alpha", "proj-s");
    assert_eq!(pull(&mut s, 1001, 4, 64), (vec![], 4));
    authorize(&dir, "beta", "proj-a");
    assert_eq!(pull(&mut s, 1001, 4, 64), (vec![], 4));
    assert_eq!(pull(&mut s, 0, 4, 64).0[1].event.causal_id.as_deref(), Some("sibling"));
}

#[test]
fn pruned_sources_do_not_follow_a_move_even_for_a_department_member() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    register(&mut s, "r", "release", "proj-a");
    commit(&mut s, "r", "reported");
    ok(root(&mut s, record(&input("reported", true))));
    commit(&mut s, "r", "missing");
    prune(&mut s, 4);
    ok(root(&mut s, Req::SpaceArchive { space_id: "proj-r".into() }));
    register(&mut s, "r", "release", "proj-b");
    commit_after(&mut s, "r", "new", Some("missing"));
    commit_after(&mut s, "r", "next", Some("reported"));
    authorize(&dir, "alpha", "dept");
    let check = |s: &mut Service| {
        let (rows, cursor) = pull(s, 1001, 4, 64);
        assert_eq!((rows.len(), cursor), (2, 6));
        assert!(rows.iter().all(|row| row.event.causal_id.is_none()));
        assert!(pull(s, 0, 4, 64).0.iter().all(|row| row.event.causal_id.is_some()));
    };
    check(&mut s);
    drop(s);
    check(&mut dir.open());
}

fn mixed_organization_events(s: &mut Service) {
    seed_operations(s);
    for (id, org) in [("optional", None), ("conflict", Some("beta"))] {
        let mut template = serde_json::to_value(s.templates.get("line-a", "1.0.0").unwrap()).unwrap();
        template["id"] = json!(id);
        template.as_object_mut().unwrap().remove("organization");
        if let Some(org) = org {
            template["organization"] = json!(org);
        }
        let register = Req::TemplateRegister(serde_json::from_value(template).unwrap());
        assert!(matches!(root(s, register), Resp::Template(_)));
    }
    for (instance, template) in [("internal", "optional"), ("other", "conflict"), ("external", "optional")] {
        let start = Req::TemplateInstanceStart {
            instance_id: instance.into(),
            template_id: template.into(),
            version: "1.0.0".into(),
        };
        assert!(matches!(root(s, start), Resp::TemplateInstance(_)));
        if instance != "external" {
            let done = Req::TemplateNodeComplete { instance_id: instance.into(), step_id: "check".into() };
            assert!(matches!(root(s, done), Resp::TemplateInstance(_)));
        }
    }
    let deliver = Req::WorkflowEventDeliver {
        event_id: "empty".into(),
        causal_id: Some("internal-check-1".into()),
        organization: String::new(),
        space_id: "proj-a".into(),
        workflow_id: "external".into(),
        step: "check".into(),
        attempt: 1,
        payload: "raw".into(),
    };
    assert!(matches!(root(s, deliver), Resp::EventDelivery { .. }));
    commit_after(s, "a", "regular", Some("empty"));
}

fn check_mixed_pages(s: &mut Service) {
    let (rows, cursor) = pull(s, 1001, 2, 2);
    assert_eq!((rows.len(), cursor), (2, 5));
    assert_eq!(rows[0].event.event_id, "internal-check-1");
    assert_eq!(rows[1].event.event_id, "empty");
    assert_eq!(rows[1].event.causal_id.as_deref(), Some("internal-check-1"));
    let (rows, cursor) = pull(s, 1001, cursor, 2);
    assert_eq!((rows.len(), cursor), (1, 6));
    assert_eq!(rows[0].event.event_id, "regular");
    assert_eq!(rows[0].event.causal_id.as_deref(), Some("empty"));
    assert_eq!(pull(s, 1004, 2, 4), (vec![], 2));
    assert_eq!(pull(s, 0, 2, 4).0[1].event.event_id, "other-check-1");
}

#[test]
fn optional_organization_uses_ordinary_space_membership_and_frozen_predecessors() {
    let dir = TestDir::new();
    let mut s = dir.open();
    mixed_organization_events(&mut s);
    check_mixed_pages(&mut s);
    drop(s);
    let mut s = dir.open();
    check_mixed_pages(&mut s);
    for id in ["internal-check-1", "empty", "other-check-1"] {
        denied(root(&mut s, record(&input(id, true))));
        assert_eq!(dashboard(&mut s, json!({"event_id":id}))["live"]["retained"], 0);
    }
    prune(&mut s, 3);
    drop(s);
    let mut s = dir.open();
    assert_eq!(pull(&mut s, 1001, 3, 1).0[0].event.causal_id.as_deref(), Some("internal-check-1"));
}

#[test]
fn optional_organization_legacy_snapshot_cannot_prove_pruned_or_rebuilt_sources() {
    let dir = TestDir::new();
    let mut s = dir.open();
    mixed_organization_events(&mut s);
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old["events"].as_object_mut().unwrap().remove("projects");
    s.wal.compact(&serde_json::from_value(old).unwrap()).unwrap();
    drop(s);
    let mut s = dir.open();
    check_mixed_pages(&mut s);
    prune(&mut s, 3);
    let (rows, cursor) = pull(&mut s, 1001, 3, 1);
    assert_eq!((rows.len(), cursor), (1, 5));
    assert_eq!(rows[0].event.causal_id, None);
    ok(root(&mut s, Req::SpaceArchive { space_id: "proj-a".into() }));
    register(&mut s, "a", "project", "dept");
    commit_after(&mut s, "a", "rebuilt", Some("empty"));
    drop(s);
    let (rows, cursor) = pull(&mut dir.open(), 1001, 3, 4);
    assert_eq!((rows.len(), cursor), (1, 7));
    assert_eq!(rows[0].event.event_id, "rebuilt");
    assert_eq!(rows[0].event.causal_id, None);
}

#[test]
fn legacy_project_alone_never_authorizes_a_pruned_predecessor() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    register(&mut s, "r", "release", "proj-a");
    commit(&mut s, "r", "unknown");
    commit_after(&mut s, "r", "ordinary", Some("unknown"));
    prune(&mut s, 3);
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old["events"]["projects"] = json!({"unknown":"proj-a"});
    s.wal.compact(&serde_json::from_value(old).unwrap()).unwrap();
    drop(s);
    let mut s = dir.open();
    let (rows, cursor) = pull(&mut s, 1001, 3, 64);
    assert_eq!((rows.len(), cursor), (1, 4));
    assert_eq!(rows[0].event.causal_id, None);
    assert_eq!(pull(&mut s, 0, 3, 64).0[0].event.causal_id.as_deref(), Some("unknown"));
    ok(root(&mut s, Req::SpaceArchive { space_id: "proj-r".into() }));
    register(&mut s, "r", "release", "proj-a");
    commit_after(&mut s, "r", "fresh", Some("ordinary"));
    drop(s);
    let (rows, cursor) = pull(&mut dir.open(), 1001, 3, 64);
    assert_eq!((rows.len(), cursor), (1, 5));
    assert_eq!(rows[0].event.event_id, "fresh");
    assert_eq!(rows[0].event.causal_id, None);
}
