use super::*;
use factory_core::build::RunOutcome;
use factory_core::tickets::TicketStatus;

fn request(value: Value) -> Req {
    serde_json::from_value(value).unwrap()
}
fn trace(filter: Value) -> Req {
    request(json!({"FeedbackTrace":filter}))
}
fn feedback(body: Value) -> Req {
    request(json!({"Feedback":body}))
}
fn invalid(resp: Resp) {
    assert!(matches!(resp, Resp::Err { code: abi::EINVAL, .. }), "{resp:?}");
}
fn read(s: &mut Service, filter: Value) -> Value {
    let response = serde_json::to_value(root(s, trace(filter))).unwrap();
    assert!(response["Feedback"].is_object(), "{response}");
    response["Feedback"].clone()
}
fn reuse(id: &str) -> Value {
    json!({"reuse":{"event_id":id,"usage_id":format!("use-{id}"),"entry_id":"kb","run_id":"fx-run-1",
        "baseline_minutes":40,"actual_minutes":50,"review_minutes":5}})
}

// 复用 10.1 现行构建链，预置受控版本，使用真实运行、授权、消费、知识发布和 T3 事件。
fn evidence(s: &mut Service) {
    seed_operations(s);
    commit(s, "a", "c");
    ok(root(s, record(&input("c", true))));
    seed_credit(s, "proj-b", "proj-a", &["use-a", "use-c"]);
}

fn seed_credit(s: &mut Service, source: &str, consumer: &str, ids: &[&str]) {
    seed_credit_for_digest(s, source, consumer, ids, "digest");
}

fn seed_credit_for_digest(s: &mut Service, source: &str, consumer: &str, ids: &[&str], digest: &str) {
    s.tickets
        .open(
            serde_json::from_value(json!({"id":"t","space_id":source,"reporter":"customer",
        "reporter_party":"end_user","title":"故障","detail":"private","status":"open"}))
            .unwrap(),
        )
        .unwrap();
    s.tickets.resolve("t", "fixed".into()).unwrap();
    s.incidents
        .open_incident(
            serde_json::from_value(json!({"incident_id":"inc","organization":"alpha",
        "space_id":source,"ticket_id":"t","release_id":"release","version_diff":"v1-v2",
        "affected_services":["api"],"recovery_attempts":0,"recovery_succeeded":false,
        "created_at_ms":1,"evidence":[]}))
            .unwrap(),
            true,
        )
        .unwrap();
    s.incidents
        .register_fix(
            serde_json::from_value(json!({"fix_id":"fix","incident_id":"inc",
        "version_label":"v2","artifact_digest":digest,"submitted_by":"dev","reviewed":false,
        "reviewed_by":"","review_accepted":false,"reviewed_at_ms":0}))
            .unwrap(),
        )
        .unwrap();
    s.incidents.review_fix("fix", "customer", true, 4).unwrap();
    s.incidents
        .publish_knowledge(
            serde_json::from_value(json!({"entry_id":"kb","incident_id":"inc",
        "fix_id":"fix","title":"回归规则","handling_steps":["check"],"published_by":"arch","at_ms":5}))
            .unwrap(),
        )
        .unwrap();
    let actors = std::mem::replace(
        &mut s.actors,
        ActorDirectory::from_entries(vec![(1003, "checker".into(), ActorRole::Admin)]).unwrap(),
    );
    let (build, reports) = common::seed_build_chain(
        &mut |role, req| match role {
            common::Role::Author => root(s, req),
            common::Role::Reviewer => s.handle_uds(caller(1003), req),
        },
        source,
        digest,
        "fx",
    );
    s.actors = actors;
    s.market.versions.insert(
        "rule@v2".into(),
        serde_json::from_value(json!({"component_id":"rule",
        "version":"v2","organization":"alpha","space_id":source,"category":"rule","name":"Rule","entrypoint":"hook.sh",
        "license":{"license_id":"apache-2.0","text_ref":"licenses/apache-2.0.txt"},
        "artifact_digest":digest,"quality":{"build_id":build,"report_ids":reports},
        "status":"controlled","registered_by":"arch","at_ms":6}))
        .unwrap(),
    );
    s.market
        .register_grant(
            serde_json::from_value(json!({"grant_id":"g","organization":"alpha","space_id":source,
        "grantee_spaces":[consumer],"target":{"version":{"component_id":"rule","version":"v2"}},
        "valid_until_ms":u64::MAX,"granted_by":"arch","at_ms":7}))
            .unwrap(),
        )
        .unwrap();
    for id in ids {
        s.market
            .consume_in_spaces(
                &s.spaces,
                serde_json::from_value(
                    json!({"usage_id":id,"organization":"alpha","consumer_space_id":consumer,
            "consumer_project_id":"proj-a","component_id":"rule","version":"v2","artifact_digest":digest,
            "grant_id":"g","executable":true,"by":"dev","at_ms":8}),
                )
                .unwrap(),
            )
            .unwrap();
    }
    s.wal.compact(&s.snapshot()).unwrap();
}

#[test]
fn cross_project_ledger_once_even_after_revocation_and_replay() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    denied(s.handle_uds(caller(9999), feedback(reuse("a"))));
    denied(s.handle_uds(caller(1001), feedback(reuse("a"))));
    ok(root(&mut s, feedback(reuse("a"))));
    ok(root(&mut s, feedback(reuse("a"))));
    let mut conflict = reuse("a");
    conflict["reuse"]["actual_minutes"] = json!(0);
    invalid(root(&mut s, feedback(conflict)));
    assert!(matches!(
        root(
            &mut s,
            Req::MarketVersionRevoke {
                component_id: "rule".into(),
                version: "v2".into(),
                reason: "withdraw".into()
            }
        ),
        Resp::MarketVersion(_)
    ));
    drop(s);
    let mut s = dir.open();
    invalid(root(&mut s, feedback(reuse("c"))));
    ok(root(&mut s, feedback(reuse("a"))));
    let data = scoped(&mut s, json!({"project":"proj-a"}));
    assert_eq!(data["report"]["v1"]["reuse_net"]["denominator"], 1);
    assert_eq!(data["report"]["v1"]["reuse_net"]["value"], -15.0);
    assert!(!data.to_string().contains("proj-b"));
    assert_eq!(dashboard(&mut s, json!({"event_id":"c"}))["report"]["v1"]["reuse_net"]["denominator"], 0);
    for filter in [json!({"ticket":"t"}), json!({"usage":"use-a"}), json!({"event":"a"})] {
        denied(s.handle_uds(caller(9999), trace(filter.clone())));
        let mine = serde_json::to_value(s.handle_uds(caller(1001), trace(filter.clone()))).unwrap();
        assert_eq!(mine["Feedback"]["uses"], json!([]));
        let data = read(&mut s, filter);
        let row = &data["uses"][0];
        assert_eq!(row["workflow_id"], "work-a");
        assert_eq!(row["fix_id"], "fix");
        assert_eq!(row["usage"]["version"], "v2");
        assert_eq!(row["report_id"], "fx-rep-1");
    }
}

#[test]
fn unrelated_or_failed_evidence_cannot_earn_credit() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    for change in [
        |s: &mut Service| s.tickets.tickets.get_mut("t").unwrap().status = TicketStatus::Open,
        |s: &mut Service| s.tickets.tickets.get_mut("t").unwrap().space_id = "proj-a".into(),
        |s: &mut Service| s.incidents.fixes.get_mut("fix").unwrap().review_accepted = false,
        |s: &mut Service| s.incidents.fixes.get_mut("fix").unwrap().version_label = "v3".into(),
        |s: &mut Service| s.market.usages.get_mut("use-a").unwrap().artifact_digest = "fake".into(),
        |s: &mut Service| s.market.usages.get_mut("use-a").unwrap().consumer_project_id = "proj-b".into(),
        |s: &mut Service| s.market.versions.get_mut("rule@v2").unwrap().organization = "beta".into(),
        |s: &mut Service| s.market.grants.clear(),
        |s: &mut Service| s.builds.builds.get_mut("bld-fx").unwrap().space_id = "proj-a".into(),
        |s: &mut Service| s.builds.runs.get_mut("fx-run-1").unwrap().outcome = RunOutcome::Failed,
        |s: &mut Service| s.builds.reports.clear(),
        |s: &mut Service| s.incidents.knowledge.clear(),
    ] {
        let mut copy = dir.open();
        change(&mut copy);
        assert!(matches!(root(&mut copy, feedback(reuse("a"))), Resp::Err { .. }));
    }
    let mut wrong = reuse("c");
    wrong["reuse"]["event_id"] = json!("a");
    invalid(root(&mut s, feedback(wrong)));
    assert_eq!(dashboard(&mut s, json!({}))["report"]["v1"]["reuse_net"]["denominator"], 0);
}

fn experiment(dir: &TestDir) -> (Service, Value) {
    let mut s = dir.open();
    seed_operations(&mut s);
    commit(&mut s, "a", "c");
    ok(root(&mut s, record(&input("c", false))));
    let mut next = s.templates.get("line-a", "1.0.0").unwrap().clone();
    next.version = "2.0.0".into();
    next.nodes[0].requires_approval = true;
    let proposal = json!({"propose":{"proposal_id":"change","baseline_version":"1.0.0","next":next,
        "reason":"新工具上线后出现失败，增加人工复核","before":[{"event_id":"a","revision":1}],
        "after":[{"event_id":"c","revision":1}]}});
    (s, proposal)
}
fn key(project: &str, space: &str) -> Value {
    json!({"organization":"alpha","project_id":project,"space_id":space,"proposal_id":"change"})
}
fn decide(target: Value, approve: bool) -> Req {
    feedback(json!({"review":{"target":target,"approve":approve,"comment":"已核对失败样本"}}))
}
fn review(approve: bool) -> Req {
    decide(key("proj-a", "proj-a"), approve)
}
fn reviewer(s: &mut Service) {
    s.actors = ActorDirectory::from_entries(vec![
        (1001, "ops".into(), ActorRole::Architect),
        (1002, "dev".into(), ActorRole::Architect),
    ])
    .unwrap();
}
#[test]
fn only_an_independent_scoped_review_publishes_and_replays() {
    let dir = TestDir::new();
    let (mut s, p) = experiment(&dir);
    denied(s.handle_uds(caller(1001), feedback(p.clone())));
    ok(root(&mut s, feedback(p.clone())));
    ok(root(&mut s, feedback(p.clone())));
    let mut other = p.clone();
    other["propose"]["reason"] = json!("替换");
    invalid(root(&mut s, feedback(other)));
    invalid(root(&mut s, review(true)));
    denied(s.handle_uds(caller(1001), review(true)));
    assert!(s.templates.get("line-a", "2.0.0").is_none());
    drop(s);
    let mut s = dir.open();
    reviewer(&mut s);
    denied(s.handle_uds(caller(1002), review(true)));
    ok(s.handle_uds(caller(1001), review(true)));
    assert!(s.templates.get("line-a", "2.0.0").unwrap().nodes[0].requires_approval);
    drop(s);
    let mut s = dir.open();
    reviewer(&mut s);
    ok(s.handle_uds(caller(1001), review(true)));
    invalid(s.handle_uds(caller(1001), review(false)));
    let data = read(&mut s, json!({"event":"c"}));
    let row = &data["proposals"][0];
    assert_eq!(row["review"]["actor"], "ops");
    assert_eq!(row["review"]["input"]["comment"], "已核对失败样本");
    assert_eq!(row["input"]["after"][0]["revision"], 1);
    assert_eq!(read(&mut s, json!({"proposal":key("proj-a","proj-a")})), data);
    let Resp::Audits(audits) = root(&mut s, Req::AuditList) else { panic!() };
    assert_eq!(
        audits
            .iter()
            .filter(
                |a| a.target == r#"review:["alpha","proj-a","proj-a","change"]"# && a.reason == "committed"
            )
            .count(),
        1
    );
    assert!(matches!(
        root(
            &mut s,
            Req::TemplateInstanceStart {
                instance_id: "new-work".into(),
                template_id: "line-a".into(),
                version: "2.0.0".into()
            }
        ),
        Resp::TemplateInstance(_)
    ));
}

#[test]
fn samples_cannot_overlap_cross_projects_or_omit_failures() {
    let dir = TestDir::new();
    let (mut s, p) = experiment(&dir);
    for (key, bad) in [
        ("/after/0/event_id", json!("a")),
        ("/after/0/event_id", json!("b")),
        ("/after/0/revision", json!(3)),
        ("/next/version", json!("1.0.0")),
        ("/next/nodes", json!([])),
        ("/next/organization", json!("other")),
        ("/next/space_id", json!("proj-b")),
        ("/reason", json!(" ")),
    ] {
        let mut bad_p = p.clone();
        *bad_p["propose"].pointer_mut(key).unwrap() = bad;
        assert!(matches!(root(&mut s, feedback(bad_p)), Resp::Err { .. }), "{key}");
    }
    commit(&mut s, "a", "d");
    ok(root(&mut s, record(&input("d", true))));
    let mut selected = p.clone();
    selected["propose"]["after"][0]["event_id"] = json!("d");
    invalid(root(&mut s, feedback(selected)));
    // 保留一次失败、另漏一次失败也必须拒绝。
    commit(&mut s, "a", "e");
    ok(root(&mut s, record(&input("e", false))));
    let mut partial = p.clone();
    partial["propose"]["after"].as_array_mut().unwrap().push(json!({"event_id":"d","revision":1}));
    invalid(root(&mut s, feedback(partial)));
    assert_eq!(read(&mut s, json!({"proposal":key("proj-a","proj-a")}))["proposals"], json!([]));
}

#[test]
fn rejected_stale_or_unsynced_changes_do_not_publish() {
    for case in ["reject", "base", "occupied", "revision", "wal"] {
        let dir = TestDir::new();
        let (mut s, p) = experiment(&dir);
        ok(root(&mut s, feedback(p)));
        reviewer(&mut s);
        match case {
            "reject" => {
                ok(s.handle_uds(caller(1001), review(false)));
            }
            "base" | "occupied" => {
                let mut t = s.templates.get("line-a", "1.0.0").unwrap().clone();
                if case == "occupied" {
                    t.version = "2.0.0".into()
                }
                t.nodes[0].name = "other".into();
                assert!(matches!(root(&mut s, Req::TemplateRegister(t)), Resp::Template(_)));
            }
            "revision" => {
                let mut row = input("c", false);
                row["revision"] = json!(2);
                row["occurred_ms"] = json!(s.operations.book.history("c")[0].reading.occurred_ms);
                ok(root(&mut s, record(&row)));
            }
            _ => {
                let path = dir.0.join("state.wal.jsonl");
                std::fs::rename(&path, dir.0.join("old")).unwrap();
                std::fs::create_dir(&path).unwrap();
            }
        }
        let before = s.templates.clone();
        let response = s.handle_uds(caller(1001), review(true));
        if case == "wal" {
            assert!(matches!(response, Resp::Err { code: abi::EIO, .. }));
            assert!(s.is_halted())
        } else {
            invalid(response)
        }
        assert_eq!(s.templates, before, "{case}");
    }
}

#[test]
fn booked_event_cannot_be_reassigned_by_a_later_reading() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    ok(root(&mut s, feedback(reuse("a"))));
    let mut row = input("a", true);
    row["revision"] = json!(2);
    row["occurred_ms"] = json!(s.operations.book.history("a")[0].reading.occurred_ms);
    row["reuse_id"] = json!("use-c");
    invalid(root(&mut s, record(&row)));
    row["reuse_id"] = json!("use-a");
    ok(root(&mut s, record(&row)));
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let mut s = dir.open();
    assert_eq!(dashboard(&mut s, json!({}))["report"]["v1"]["reuse_net"]["value"], -15.0);
}

#[test]
fn missing_and_private_usage_or_run_are_indistinguishable() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    // 持有来源和消费两侧权限的操作者也不能探测第三个空间的记录。
    let mut body = reuse("a");
    body["reuse"]["run_id"] = json!("missing");
    denied(root(&mut s, feedback(body)));
    s.builds.runs.get_mut("fx-run-1").unwrap().space_id = "unbound".into();
    denied(root(&mut s, feedback(reuse("a"))));
    s.builds.runs.get_mut("fx-run-1").unwrap().space_id = "proj-b".into();
    s.market.usages.get_mut("use-a").unwrap().consumer_space_id = "unbound".into();
    denied(root(&mut s, feedback(reuse("a"))));
}

#[test]
fn pruned_missing_sample_blocks_publication_and_old_snapshots_load() {
    let dir = TestDir::new();
    let (mut s, p) = experiment(&dir);
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old.as_object_mut().unwrap().remove("feedback");
    let _: factory_core::wal::FactoryStateSnapshot = serde_json::from_value(old).unwrap();
    ok(root(&mut s, feedback(p)));
    commit(&mut s, "a", "unreported");
    let cursor = s.events.committed();
    assert!(matches!(
        root(&mut s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor }),
        Resp::EventRetention { .. }
    ));
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let mut s = dir.open();
    reviewer(&mut s);
    invalid(s.handle_uds(caller(1001), review(true)));
    assert!(s.templates.get("line-a", "2.0.0").is_none());
    assert_eq!(
        read(&mut s, json!({"proposal":key("proj-a","proj-a")}))["proposals"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn invalidated_build_or_case_blocks_only_new_credit() {
    use factory_core::design::DependencyStatus;
    for build in [true, false] {
        let dir = TestDir::new();
        let mut s = dir.open();
        evidence(&mut s);
        ok(root(&mut s, feedback(reuse("a"))));
        if build {
            s.designs.builds.get_mut("bld-fx").unwrap().status = DependencyStatus::Invalidated;
        } else {
            s.designs.cases.get_mut("case-fx").unwrap().status = DependencyStatus::Invalidated;
        }
        assert_eq!(s.builds.builds["bld-fx"].status, factory_core::build::BuildStatus::Passed);
        invalid(root(&mut s, feedback(reuse("c"))));
        ok(root(&mut s, feedback(reuse("a"))));
        assert_eq!(dashboard(&mut s, json!({}))["report"]["v1"]["reuse_net"]["denominator"], 1);
    }
}

#[test]
fn reregistered_baseline_uses_only_its_own_instances() {
    let dir = TestDir::new();
    let (mut s, mut p) = experiment(&dir);
    commit(&mut s, "a", "old-unreported");
    let mut next = s.templates.get("line-a", "1.0.0").unwrap().clone();
    next.nodes[0].name = "重登".into();
    assert!(matches!(root(&mut s, Req::TemplateRegister(next)), Resp::Template(_)));
    for id in ["first", "second"] {
        commit(&mut s, "a", id);
        ok(root(&mut s, record(&input(id, id == "first"))));
    }
    let cursor = s.events.committed();
    assert!(matches!(
        root(&mut s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor }),
        Resp::EventRetention { .. }
    ));
    drop(s);
    let mut s = dir.open();
    p["propose"]["next"]["nodes"][0]["name"] = json!("重登");
    p["propose"]["after"][0]["event_id"] = json!("second");
    invalid(root(&mut s, feedback(p.clone())));
    p["propose"]["before"][0]["event_id"] = json!("first");
    ok(root(&mut s, feedback(p)));
    reviewer(&mut s);
    ok(s.handle_uds(caller(1001), review(true)));
    assert_eq!(s.templates.get("line-a", "2.0.0").unwrap().nodes[0].name, "重登");
}

fn release(s: &mut Service, suffix: &str, parent: &str) {
    let space = format!("proj-{suffix}");
    let spec = json!({"SpaceCreate":{"id":space,"name":space,"kind":"release","parent_id":parent}});
    ok(root(s, request(spec)));
}
fn release_samples(s: &mut Service, suffix: &str, parent: &str) -> Value {
    release(s, suffix, parent);
    let mut t = s.templates.get("line-a", "1.0.0").unwrap().clone();
    t.id = format!("line-{suffix}");
    t.space_id = format!("proj-{suffix}");
    assert!(matches!(root(s, Req::TemplateRegister(t.clone())), Resp::Template(_)));
    for id in ["one", "two"] {
        commit(s, suffix, id);
        ok(root(s, record(&input(id, id == "one"))));
    }
    t.nodes[0].requires_approval = true;
    t.version = "2.0.0".into();
    json!({"propose":{"proposal_id":"change","baseline_version":"1.0.0","next":t,
        "reason":"来源私有记录","before":[{"event_id":"one","revision":1}],"after":[{"event_id":"two","revision":1}]}})
}
fn move_release(s: &mut Service, parent: &str) {
    ok(root(s, Req::SpaceArchive { space_id: "proj-r".into() }));
    release(s, "r", parent);
}
#[test]
fn moved_source_or_consumer_hides_history_and_denies_retries() {
    for source in [true, false] {
        let dir = TestDir::new();
        let mut s = dir.open();
        seed_operations(&mut s);
        let (owner, consumer, id, parent) =
            if source { ("proj-r", "proj-a", "a", "proj-b") } else { ("proj-b", "proj-r", "one", "proj-a") };
        release_samples(&mut s, "r", parent);
        let usage = format!("use-{id}");
        seed_credit(&mut s, owner, consumer, &[&usage]);
        ok(root(&mut s, feedback(reuse(id))));
        assert_eq!(read(&mut s, json!({"usage":usage}))["uses"].as_array().unwrap().len(), 1);
        move_release(&mut s, if source { "proj-a" } else { "proj-b" });
        drop(s);
        let mut s = dir.open();
        for filter in [json!({"ticket":"t"}), json!({"usage":usage}), json!({"event":id})] {
            let mine = serde_json::to_value(s.handle_uds(caller(1001), trace(filter.clone()))).unwrap();
            assert_eq!(mine["Feedback"]["uses"], json!([]));
            assert_eq!(read(&mut s, filter)["uses"], json!([]));
        }
        denied(root(&mut s, feedback(reuse(id))));
        assert_eq!(dashboard(&mut s, json!({}))["report"]["v1"]["reuse_net"]["denominator"], 0);
    }
}
#[test]
fn moved_proposal_denies_rejection_approval_and_resubmission() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    let p = release_samples(&mut s, "r", "proj-b");
    ok(root(&mut s, feedback(p.clone())));
    move_release(&mut s, "proj-a");
    drop(s);
    let mut s = dir.open();
    reviewer(&mut s);
    denied(s.handle_uds(caller(1001), decide(key("proj-b", "proj-r"), false)));
    denied(s.handle_uds(caller(1001), decide(key("proj-b", "proj-r"), true)));
    denied(s.handle_uds(caller(1001), decide(key("proj-a", "proj-r"), false)));
    denied(root(&mut s, feedback(p)));
    assert_eq!(read(&mut s, json!({"proposal":key("proj-b","proj-r")}))["proposals"], json!([]));
    assert_eq!(read(&mut s, json!({"event":"one"}))["proposals"], json!([]));
}
#[test]
fn foreign_number_conflict_is_not_visible_to_local_author_or_audit() {
    let dir = TestDir::new();
    let (mut s, p) = experiment(&dir);
    let other = release_samples(&mut s, "r", "proj-b");
    ok(root(&mut s, feedback(other)));
    reviewer(&mut s);
    let mut bad = p.clone();
    bad["propose"]["reason"] = json!("");
    bad["propose"]["after"] = json!([]);
    let mut errors = vec![];
    for id in ["change", "available"] {
        bad["propose"]["proposal_id"] = json!(id);
        let resp = s.handle_uds(caller(1001), feedback(bad.clone()));
        let Resp::Err { code, message } = resp else { panic!() };
        errors.push((code, message));
    }
    assert_eq!(errors[0], errors[1]);
    let Resp::Audits(log) = s.handle_uds(caller(1001), Req::AuditList) else { panic!() };
    let rejections: Vec<_> = log.iter().filter(|a| !a.allowed && a.target == "operations:feedback").collect();
    assert_eq!(rejections.len(), 2);
    assert_eq!(rejections[0].reason, rejections[1].reason);
    ok(s.handle_uds(caller(1001), feedback(p)));

    drop(s);
    let mut s = dir.open();
    reviewer(&mut s);
    let foreign = key("proj-b", "proj-r");
    denied(s.handle_uds(caller(1001), decide(foreign.clone(), false)));
    denied(root(&mut s, decide(key("proj-b", "proj-a"), true)));
    ok(root(&mut s, review(true)));
    let other = read(&mut s, json!({"proposal":foreign}));
    assert_eq!(other["proposals"].as_array().unwrap().len(), 1);
    assert_eq!(other["proposals"][0]["baseline"]["space_id"], "proj-r");
    assert!(other["proposals"][0]["review"].is_null());
    assert!(s.templates.get("line-a", "2.0.0").is_some());
    assert!(s.templates.get("line-r", "2.0.0").is_none());
}

#[test]
fn moved_proposal_review_retry_denied_after_rebuild() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    let p = release_samples(&mut s, "r", "proj-a");
    ok(root(&mut s, feedback(p)));
    reviewer(&mut s);
    let target = key("proj-a", "proj-r");
    ok(s.handle_uds(caller(1001), decide(target.clone(), false)));
    move_release(&mut s, "proj-b");
    s.actors = ActorDirectory::from_entries(vec![(1001, "ops".into(), ActorRole::Admin)]).unwrap();
    denied(s.handle_uds(caller(1001), decide(target, false)));
}

#[test]
fn first_credit_after_source_rebuild_cannot_claim_another_projects_usage() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    release_samples(&mut s, "r", "proj-b");
    seed_credit(&mut s, "proj-r", "proj-a", &["use-a"]);
    move_release(&mut s, "proj-a");
    drop(s);
    let mut s = dir.open();
    denied(s.handle_uds(caller(1001), feedback(reuse("a"))));
    denied(root(&mut s, feedback(reuse("a"))));
    let mine = serde_json::to_value(s.handle_uds(caller(1001), trace(json!({"usage":"use-a"})))).unwrap();
    assert_eq!(mine["Feedback"]["uses"], json!([]));
    assert!(!mine.to_string().contains("fx-rep-1"));
}

#[test]
fn historical_usage_without_consumption_projects_stays_unverified_on_replay() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    ok(root(&mut s, feedback(reuse("c"))));
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old["market"].as_object_mut().unwrap().remove("usage_projects");
    old["feedback"]["uses"]["use-c"].as_object_mut().unwrap().remove("consumer_project");
    let mut snapshot: factory_core::wal::FactoryStateSnapshot = serde_json::from_value(old).unwrap();
    let usage = snapshot.market.usages["use-a"].clone();
    snapshot
        .apply(&factory_core::wal::FactoryWalOp::MarketAssemblyConsume { usages: vec![usage.clone()] })
        .unwrap();
    s.wal.compact(&snapshot).unwrap();
    drop(s);
    let mut s = dir.open();
    assert_eq!(s.market.usage("use-a"), Some(&usage));
    ok(root(&mut s, feedback(reuse("c"))));
    assert_eq!(read(&mut s, json!({"usage":"use-c"}))["uses"].as_array().unwrap().len(), 1);
    denied(root(&mut s, feedback(reuse("a"))));
    assert_eq!(read(&mut s, json!({"usage":"use-a"}))["uses"], json!([]));
}

#[test]
fn live_market_paths_pin_both_projects_before_wal_recovery() {
    let dir = TestDir::new();
    let s = assembly_fixture(&dir, false);
    let entries = serde_json::to_value(&s.market).unwrap()["usage_projects"].clone();
    assert_eq!(s.market.usages.len(), 2);
    for id in s.market.usages.keys() {
        assert_eq!(entries[id]["source_project"], "proj-b");
        assert_eq!(entries[id]["consumer_project"], "proj-a");
    }
    drop(s);
    let mut s = dir.open();
    assert_eq!(serde_json::to_value(&s.market).unwrap()["usage_projects"], entries);
    move_release(&mut s, "proj-a");
    drop(s);
    let s = dir.open();
    assert_eq!(serde_json::to_value(&s.market).unwrap()["usage_projects"], entries);
}

fn assembly_fixture(dir: &TestDir, preview: bool) -> Service {
    use factory_core::lines::{AssemblyPlan, DeployTarget, LineKind};
    let mut s = dir.open();
    seed_operations(&mut s);
    release(&mut s, "r", "proj-b");
    release(&mut s, "z", "proj-a");
    let comp = dir.0.join("shared/components/rule");
    std::fs::create_dir_all(&comp).unwrap();
    std::fs::write(comp.join("hook.sh"), "#!/bin/sh\n").unwrap();
    let digest = factory_core::assembler::component_digest(&comp).unwrap();
    seed_credit_for_digest(&mut s, "proj-r", "proj-z", &[], &digest);
    let req = request(
        json!({"MarketConsume":{"usage_id":"direct","organization":"alpha","consumer_space_id":"proj-z",
        "consumer_project_id":"proj-a","component_id":"rule","version":"v2","artifact_digest":digest,"grant_id":"g","executable":true}}),
    );
    let result = root(&mut s, req);
    assert!(matches!(result, Resp::MarketUsage(_)), "{result:?}");
    let asset = request(
        json!({"AssetRegister":{"id":"rule","kind":"component","name":"rule","version":"v2","rel_path":"components/rule",
        "source_line":"component","space_id":"proj-r","shared_verified":false,"tags":[]}}),
    );
    let result = root(&mut s, asset);
    assert!(matches!(result, Resp::Asset(_)), "{result:?}");
    let plan = AssemblyPlan {
        app_id: "app-asm".into(),
        space_id: "proj-z".into(),
        line: LineKind::Component,
        component_asset_ids: vec!["rule".into()],
        target: DeployTarget::EdgeArm64,
    };
    if preview {
        use factory_core::blueprint::BlueprintSource;
        let bp = "bp".to_string();
        for req in [
            Req::BlueprintCreate {
                organization: "alpha".into(),
                space_id: plan.space_id.clone(),
                blueprint_id: bp.clone(),
                app_id: plan.app_id,
                line: plan.line,
                target: plan.target,
                source: BlueprintSource::Cli,
            },
            Req::BlueprintNodeAdd {
                blueprint_id: bp.clone(),
                node_id: "rule".into(),
                component_id: "rule".into(),
                version: "v2".into(),
                layout: String::new(),
                source: BlueprintSource::Cli,
            },
            Req::BlueprintLock { blueprint_id: bp.clone(), node_id: "rule".into() },
        ] {
            let result = root(&mut s, req);
            assert!(matches!(result, Resp::Blueprint(_)), "{result:?}");
        }
        let result = root(&mut s, Req::BlueprintValidate { blueprint_id: bp.clone() });
        assert!(matches!(&result,Resp::BlueprintValidation(v) if v.ok), "{result:?}");
        let rt = s.runtime.clone();
        let aid = rt.spawned.lock().unwrap().len() as abi::Aid + 1;
        rt.set_state(aid, abi::AgentState::Running);
        rt.log_texts.lock().unwrap().insert(
            aid,
            "node_start=rule version=v2\napp_healthy=app-asm target=EdgeArm64 ab_rollback=true\n".into(),
        );
        let worker = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while rt.spawned.lock().unwrap().len() < aid as usize && start.elapsed().as_secs() < 3 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            rt.exit(aid, 0);
        });
        let result = root(
            &mut s,
            Req::PreviewRun {
                organization: "alpha".into(),
                space_id: plan.space_id,
                blueprint_id: bp,
                preview_id: "pv".into(),
            },
        );
        worker.join().unwrap();
        let Resp::Preview(row) = result else { panic!("{result:?}") };
        assert!(row.healthy && row.reclaimed && row.fault.is_none(), "{row:?}");
        assert_eq!(row.usage_ids.len(), 1);
        assert_eq!(s.market.usages[&row.usage_ids[0]].blueprint_id, "bp");
        return s;
    }
    let result = root(&mut s, Req::AssemblyExecute { plan });
    assert!(matches!(result, Resp::Assembled(_)), "{result:?}");
    s
}

#[test]
fn assembly_duplicate_cannot_supply_project_evidence_for_first_row() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    let mut first = s.market.usages["use-a"].clone();
    first.usage_id = "duplicate".into();
    let valid = first.clone();
    first.consumer_space_id = "unbound".into();
    let mut snap = s.snapshot();
    snap.apply(&factory_core::wal::FactoryWalOp::MarketAssemblyConsume {
        usages: vec![first.clone(), valid],
    })
    .unwrap();
    assert_eq!(snap.market.usage("duplicate"), Some(&first));
    assert!(serde_json::to_value(&snap.market).unwrap()["usage_projects"].get("duplicate").is_none());
}

#[test]
fn release_events_never_follow_a_rebuilt_space() {
    for legacy in [false, true] {
        let dir = TestDir::new();
        let mut s = dir.open();
        seed_operations(&mut s);
        let mut proposal = release_samples(&mut s, "r", "proj-a");
        commit(&mut s, "r", "pending");
        assert!(matches!(
            root(
                &mut s,
                Req::TemplateInstanceStart {
                    instance_id: "internal".into(),
                    template_id: "line-r".into(),
                    version: "1.0.0".into()
                }
            ),
            Resp::TemplateInstance(_)
        ));
        assert!(matches!(
            root(
                &mut s,
                Req::TemplateNodeComplete { instance_id: "internal".into(), step_id: "check".into() }
            ),
            Resp::TemplateInstance(_)
        ));
        let internal = s.events.last_event_id_of("internal").unwrap();
        for id in [&internal[..], "pending"] {
            assert_eq!(scoped(&mut s, json!({"event_id":id}))["live"]["missing"], 1);
        }
        if legacy {
            let mut old = serde_json::to_value(s.snapshot()).unwrap();
            old["events"].as_object_mut().unwrap().remove("projects");
            s.wal.compact(&serde_json::from_value(old).unwrap()).unwrap();
            drop(s);
            s = dir.open();
            assert_eq!(scoped(&mut s, json!({"event_id":"one"}))["report"]["samples"], 1);
            let mut updated = input("one", true);
            updated["revision"] = json!(2);
            updated["occurred_ms"] = json!(s.operations.book.history("one")[0].reading.occurred_ms);
            ok(root(&mut s, record(&updated)));
            drop(s);
            s = dir.open();
            assert_eq!(scoped(&mut s, json!({"event_id":"one"}))["history"].as_array().unwrap().len(), 2);
            denied(root(&mut s, record(&input("pending", true))));
        }
        move_release(&mut s, "proj-b");
        commit_after(&mut s, "r", "new", Some("one"));
        commit_after(&mut s, "b", "outside", Some("one"));
        let check = |s: &mut Service| {
            let Resp::EventLog { entries, .. } =
                s.handle_uds(caller(1004), Req::WorkflowEventPull { after: 0, limit: 64 })
            else {
                panic!()
            };
            for row in entries {
                assert!(
                    !["one", "two", "pending", &internal].contains(&row.event.event_id.as_str()),
                    "{}",
                    row.event.event_id
                );
                assert_ne!(row.event.causal_id.as_deref(), Some("one"));
            }
            for uid in [0, 1001, 1004] {
                for id in ["one", "two", "pending", &internal] {
                    let data = serde_json::to_value(s.handle_uds(caller(uid), query(json!({"event_id":id}))))
                        .unwrap();
                    let d = &data["Operations"];
                    assert_eq!(d["live"]["retained"], 0, "{uid} {id} {data}");
                    assert_eq!(d["live"]["missing"], 0);
                    assert_eq!(d["live"]["missing_events"], json!([]));
                    assert_eq!(d["report"]["missing_events"], 0);
                    assert_eq!(d["report"]["samples"], 0);
                    assert_eq!(d["events"], json!([]));
                    assert_eq!(d["history"], json!([]));
                    denied(s.handle_uds(caller(uid), record(&input(id, true))));
                }
            }
        };
        check(&mut s);
        drop(s);
        let mut s = dir.open();
        check(&mut s);
        let d = serde_json::to_value(s.handle_uds(caller(1004), query(json!({"event_id":"new"})))).unwrap();
        assert_eq!(d["Operations"]["live"]["missing"], 1);
        assert_eq!(d["Operations"]["report"]["missing_events"], 1);
        assert!(d["Operations"]["live"]["missing_events"][0]["causal_id"].is_null());
        denied(s.handle_uds(caller(1001), record(&input("new", true))));
        ok(s.handle_uds(caller(1004), record(&input("new", true))));
        denied(root(
            &mut s,
            request(json!({"DelayResolve":{"event_id":"two","revision":1,"outcome":"wrong"}})),
        ));
        let mut snap = s.snapshot();
        let stale = factory_core::wal::FactoryWalOp::DelayResolve {
            input: factory_core::wal::operations::Resolve {
                event_id: "two".into(),
                revision: 1,
                outcome: "wrong".into(),
            },
            actor: "root".into(),
            at_ms: factory_core::workflow::now_ms(),
        };
        assert!(snap.apply(&stale).is_err());
        assert!(snap.operations.delays["two"].resolution.is_none());
        commit(&mut s, "r", "new-fail");
        ok(root(&mut s, record(&input("new-fail", false))));
        let cursor = s.events.committed();
        assert!(matches!(
            root(&mut s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor }),
            Resp::EventRetention { .. }
        ));
        drop(s);
        let mut s = dir.open();
        check(&mut s);
        let d = dashboard(&mut s, json!({"event_id":"new"}));
        assert_eq!(d["events"][0]["reading"]["project"], "proj-b");
        assert!(d["events"][0]["source"]["event"]["causal_id"].is_null());
        denied(root(&mut s, feedback(proposal.clone())));
        proposal["propose"]["before"][0]["event_id"] = json!("new");
        proposal["propose"]["after"][0]["event_id"] = json!("new-fail");
        let result = root(&mut s, feedback(proposal));
        if legacy {
            invalid(result);
        } else {
            ok(result);
        }
    }
}

#[test]
fn preview_credit_uses_consumer_ancestor() {
    app_credit(true);
}
#[test]
fn assembly_credit_uses_consumer_ancestor() {
    app_credit(false);
}
fn app_credit(preview: bool) {
    let dir = TestDir::new();
    let mut s = assembly_fixture(&dir, preview);
    let usage = s.market.usages.values().find(|u| u.usage_id != "direct").unwrap().clone();
    assert_eq!(usage.consumer_project_id, "app-asm");
    let mut t = s.templates.get("line-a", "1.0.0").unwrap().clone();
    t.id = "line-z".into();
    t.space_id = "proj-z".into();
    assert!(matches!(root(&mut s, Req::TemplateRegister(t)), Resp::Template(_)));
    commit(&mut s, "z", "benefit");
    let mut row = input("benefit", true);
    row["reuse_id"] = json!(usage.usage_id);
    row["occurred_ms"] = row["sampled_ms"].clone();
    ok(root(&mut s, record(&row)));
    let mut claim = reuse("benefit");
    claim["reuse"]["usage_id"] = json!(usage.usage_id);
    for _ in 0..2 {
        let origin = if preview { "preview" } else { "assembly" };
        assert_eq!(
            serde_json::to_value(&s.market.usage_projects[&usage.usage_id]).unwrap()["origin"],
            origin
        );
        ok(root(&mut s, feedback(claim.clone())));
        let history = read(&mut s, json!({"event":"benefit"}));
        assert_eq!(history["uses"].as_array().unwrap().len(), 1);
        assert_eq!(history["uses"][0]["usage"]["consumer_project_id"], "app-asm");
        assert_eq!(history["uses"][0]["consumer_project"], "proj-a");
        let data = scoped(&mut s, json!({"event_id":"benefit"}));
        assert_eq!(data["report"]["v1"]["reuse_net"]["denominator"], 1);
        assert_eq!(data["report"]["v1"]["reuse_net"]["value"], -15.0);
        drop(s);
        s = dir.open();
    }
}

#[test]
fn event_trace_pages_by_wire_bytes_without_gaps() {
    let dir = TestDir::new();
    let (mut s, p) = experiment(&dir);
    ok(root(&mut s, feedback(p)));
    let small = read(&mut s, json!({"event":"a"}));
    assert_eq!(small.as_object().unwrap().len(), 2);
    assert_eq!(small["proposals"][0]["baseline"]["id"], "line-a");
    // 从已校验的提案扩充大账本，原因含 JSON 转义。避免 4096 次整库快照。
    let mut row = s.feedback.proposals.pop_first().unwrap().1;
    row.submission.input.reason = "\"".repeat(4096);
    let mut expected = Vec::new();
    for n in 0..4096 {
        let id = format!("change-{n:04}");
        row.submission.input.proposal_id = id.clone();
        let key = row.submission.input.target(&s.spaces).unwrap();
        s.feedback.proposals.insert(key.encoded(), row.clone());
        expected.push(id);
    }
    let mut filter = json!({"event":"a"});
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let result = s.handle_uds(caller(1001), trace(filter));
        let bytes = serde_json::to_vec(&result).unwrap();
        assert!(bytes.len() <= abi::MAX_FRAME_BYTES, "{} bytes", bytes.len());
        let page = serde_json::to_value(result).unwrap()["Feedback"].take();
        let summaries = page["summaries"].as_array().unwrap();
        assert!(!summaries.is_empty());
        assert_eq!(page["proposals"], json!([]));
        for summary in summaries {
            seen.push(summary["target"]["proposal_id"].as_str().unwrap().to_owned());
        }
        pages += 1;
        assert!(pages <= 4096);
        if page["next"].is_null() {
            break;
        }
        filter = page["next"].clone();
        if pages == 1 {
            let hidden = serde_json::to_value(s.handle_uds(caller(1004), trace(filter.clone()))).unwrap();
            assert_eq!(hidden["Feedback"], json!({"uses":[],"proposals":[]}));
            let full = read(&mut s, json!({"proposal":summaries[0]["target"]}));
            assert_eq!(full["proposals"][0]["input"]["reason"], row.submission.input.reason);
        }
    }
    println!("{pages} pages, {} proposals", seen.len());
    assert!(pages > 1);
    assert_eq!(seen, expected);
}

#[test]
fn ticket_pages_keep_each_visible_use_once() {
    let dir = TestDir::new();
    let mut s = dir.open();
    evidence(&mut s);
    ok(root(&mut s, feedback(reuse("a"))));
    let mut credit = s.feedback.uses.pop_first().unwrap().1;
    let mut expected = Vec::new();
    for n in 0..1024 {
        let id = format!("use-{n:04}");
        credit.usage.usage_id = id.clone();
        credit.record.input.usage_id = id.clone();
        credit.record.input.event_id = format!("event-{n:04}");
        s.feedback.uses.insert(id.clone(), credit.clone());
        expected.push(id);
    }
    let mut page = read(&mut s, json!({"ticket":"t"}));
    assert!(page["next"].is_object());
    let mut ids = Vec::new();
    loop {
        assert!(serde_json::to_vec(&page).unwrap().len() < abi::MAX_FRAME_BYTES);
        let rows = page["uses"].as_array().unwrap();
        assert!(!rows.is_empty());
        ids.extend(rows.iter().map(|r| r["usage"]["usage_id"].as_str().unwrap().to_owned()));
        assert!(ids.len() <= expected.len());
        if page["next"].is_null() {
            break;
        }
        page = read(&mut s, page["next"].take());
    }
    assert_eq!(ids, expected);
}

#[test]
fn direct_consumer_cannot_claim_app_identity_with_a_blueprint() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    seed_credit(&mut s, "proj-b", "proj-a", &[]);
    let result = root(
        &mut s,
        request(json!({"MarketConsume":{"usage_id":"use-direct","organization":"alpha",
        "consumer_space_id":"proj-a","consumer_project_id":"app-asm","blueprint_id":"bp",
        "component_id":"rule","version":"v2","artifact_digest":"digest","grant_id":"g","executable":true}})),
    );
    assert!(matches!(result, Resp::MarketUsage(_)), "{result:?}");
    commit(&mut s, "a", "direct");
    let mut row = input("direct", true);
    row["occurred_ms"] = row["sampled_ms"].clone();
    ok(root(&mut s, record(&row)));
    drop(s);
    let mut s = dir.open();
    denied(root(&mut s, feedback(reuse("direct"))));
    assert_eq!(read(&mut s, json!({"event":"direct"}))["uses"], json!([]));
}
