mod common;
#[path = "common/feedback.rs"]
mod feedback;
#[path = "common/operations.rs"]
mod fixture;
#[path = "common/subscription.rs"]
mod subscription;
use factory_core::governance::ActorRole;
use factoryd::{auth::ActorDirectory, cred::UdsCaller, FactoryRequest as Req, FactoryResponse as Resp};
use fixture::*;
use serde_json::{json, Value};
use std::path::PathBuf;

struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("operations-{}-{nonce}-{id}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(
            dir.join("members.toml"),
            r#"[[organization]]
id = "alpha"
departments = ["dept"]
[[membership]]
organization = "alpha"
space = "proj-a"
principal = "ops"
post = "ops"
not_before = 0
policy_version = 1
[[membership]]
organization = "alpha"
space = "proj-b"
principal = "ops-b"
post = "ops"
not_before = 0
policy_version = 1
[[membership]]
organization = "alpha"
space = "proj-a"
principal = "peer"
post = "ops"
not_before = 0
policy_version = 1
"#,
        )
        .unwrap();
        Self(dir)
    }
    fn open(&self) -> Service {
        let d = &self.0;
        let mut s = Service::new(
            Default::default(),
            d.join("state.json"),
            d.join("tools"),
            d.join("shared"),
            d.join("workspaces"),
        )
        .unwrap()
        .with_memberships(&d.join("members.toml"))
        .unwrap();
        s.actors = ActorDirectory::from_entries(vec![
            (1001, "ops".into(), ActorRole::OpsEngineer),
            (1002, "dev".into(), ActorRole::Developer),
            (1004, "ops-b".into(), ActorRole::OpsEngineer),
            (1005, "peer".into(), ActorRole::OpsEngineer),
        ])
        .unwrap();
        s
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn caller(uid: u32) -> UdsCaller {
    UdsCaller { uid, gid: uid, pid: None }
}
fn ok(resp: Resp) {
    assert!(matches!(resp, Resp::Ok), "{resp:?}");
}
fn denied(resp: Resp) {
    assert!(matches!(resp, Resp::Err { code: abi::EPERM, .. }), "{resp:?}");
}

#[test]
fn observations_replay_after_pruning_and_restart() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [mut row, other] = seed_operations(&mut s);
    ok(s.handle_uds(caller(1001), record(&row)));
    denied(s.handle_uds(caller(1002), record(&row)));
    denied(s.handle_uds(caller(1001), record(&other)));
    denied(root(&mut s, record(&input("unknown", true))));
    let mut conflict = row.clone();
    conflict["actual_tokens"] = json!(99);
    assert!(matches!(root(&mut s, record(&conflict)), Resp::Err { code: abi::EINVAL, .. }));
    commit(&mut s, "a", "unrecorded");
    assert!(matches!(
        root(&mut s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor: 3 }),
        Resp::EventRetention { .. }
    ));
    denied(root(&mut s, record(&input("unrecorded", true))));
    row["revision"] = json!(2);
    row["actual_tokens"] = json!(0);
    ok(root(&mut s, record(&row)));
    let mut snap = serde_json::to_value(s.snapshot()).unwrap();
    snap.as_object_mut().unwrap().remove("operations");
    let _: factory_core::wal::FactoryStateSnapshot = serde_json::from_value(snap).unwrap();
    drop(s);
    let mut s = dir.open();
    ok(root(&mut s, record(&row)));
    let report = dashboard(&mut s, json!({"event_id":"a"}));
    assert_eq!(report["report"]["conflicts"], 1);
    assert_eq!(report["live"]["pruned"], true);
    assert_eq!(report["events"][0]["reading"]["actual_tokens"], 0);
    let Resp::Audits(audits) = root(&mut s, Req::AuditList) else { panic!("audit list") };
    assert_eq!(audits.iter().filter(|a| a.allowed && a.target == "observation:a:2").count(), 1);
    let restored = serde_json::to_value(s.snapshot()).unwrap();
    assert_eq!(restored["operations"]["book"]["by_event"]["a"].as_array().unwrap().len(), 2);
}

fn query(params: Value) -> Req {
    serde_json::from_value(json!({"OperationsReport":params})).unwrap()
}
fn dashboard(s: &mut Service, params: Value) -> Value {
    let resp = root(s, query(params));
    serde_json::to_value(resp).unwrap()["Operations"].take()
}
#[test]
fn traceable_unavailable_recomputed() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [mut a, mut b] = seed_operations(&mut s);
    commit(&mut s, "a", "missing");
    b["quality_passed"] = json!(true);
    assert!(matches!(root(&mut s, record(&b)), Resp::Err { .. }));
    let data = dashboard(&mut s, json!({}));
    assert_eq!(data["report"]["samples"], 2);
    assert_eq!(data["report"]["v1"]["first_pass"]["denominator"], 2);
    assert_eq!(data["report"]["v2"]["first_pass"]["denominator"], 1);
    assert_eq!(data["report"]["formula_failure_exclusion_warning"], true);
    assert_eq!(data["report"]["conflicts"], 1);
    assert_eq!(data["report"]["missing_ids"], json!(["missing"]));
    assert_eq!(data["events"][0]["source"]["event"]["workflow_id"], "work-a");
    assert_eq!(data["events"][0]["reading"]["version"], "1.0.0");
    assert_eq!(data["report"]["v1"]["reuse_net"]["denominator"], 0);
    let mine = serde_json::to_value(s.handle_uds(caller(1001), query(json!({})))).unwrap();
    assert_eq!(mine["Operations"]["report"]["samples"], 1);
    assert_eq!(mine["Operations"]["report"]["conflicts"], 0);
    assert!(!mine.to_string().contains("proj-b"));
    a["revision"] = json!(2);
    a["sampled_ms"] = Value::Null;
    ok(root(&mut s, record(&a)));
    let project = json!({"project":"proj-a","version":"1.0.0","department":"dept"});
    let data = dashboard(&mut s, project.clone());
    assert_eq!(data["report"]["v1"]["first_pass"]["excluded"]["a"], "missing_sampled_ms");
    assert!(data["report"]["v1"]["first_pass"]["value"].is_null());
    assert_eq!(data["report"]["backtests"][0]["pairs"], 0);
    a["revision"] = json!(3);
    a["sampled_ms"] = json!(factory_core::workflow::now_ms());
    ok(root(&mut s, record(&a)));
    ok(root(&mut s, record(&a)));
    let data = dashboard(&mut s, project);
    assert_eq!(data["report"]["samples"], 1);
    assert_eq!(data["report"]["revisions"], 2);
    assert_eq!(data["report"]["v1"]["first_pass"]["value"], 1.0);
    assert_eq!(data["report"]["backtests"][0]["mean_error_tokens"], 25.0);
    let data = dashboard(&mut s, json!({"event_id":"a","start_ms":1}));
    assert_eq!(data["history"].as_array().unwrap().len(), 3);
    assert!(data["report"]["missing_events"].is_null());
    assert_eq!(data["live"]["retained"], 1);
}

#[test]
fn delay_outcome_is_owned_and_referenceable_after_restart() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    let details = dashboard(&mut s, json!({"event_id":"b"}));
    let task = &details["events"][0]["delay"];
    assert_eq!(task["reference"], "delay:b:1");
    assert!(task["owner"].is_string());
    assert!(task["resolution"].is_null());
    let close = |text: &str| {
        serde_json::from_value(json!({"DelayResolve":{"event_id":"b","revision":1,"outcome":text}})).unwrap()
    };
    denied(s.handle_uds(caller(1001), close("wrong")));
    ok(root(&mut s, close("next iteration")));
    drop(s);
    let mut s = dir.open();
    ok(root(&mut s, close("next iteration")));
    assert!(matches!(root(&mut s, close("changed")), Resp::Err { .. }));
    let data = dashboard(&mut s, json!({"event_id":"b"}));
    assert_eq!(data["events"][0]["delay"]["resolution"]["outcome"], "next iteration");
}

#[test]
fn scoped_pagination_and_expiry_survive_replay() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    for i in 0..64 {
        let id = format!("x{i:02}");
        commit(&mut s, "a", &id);
        let mut row = input(&id, true);
        row["line"] = json!(id);
        if i == 63 {
            row["sampled_ms"] = json!(u64::MAX);
            assert!(matches!(root(&mut s, record(&row)), Resp::Err { code: abi::EINVAL, .. }));
            row["occurred_ms"] = json!(1);
            row["sampled_ms"] = json!(2);
            ok(root(&mut s, record(&row)));
        }
        ok(root(&mut s, record(&row)));
    }
    let first = dashboard(&mut s, json!({}));
    assert_eq!(first["next_offset"], 64);
    assert_eq!(first["report"]["next_strata_offset"], 64);
    assert_eq!(first["report"]["v1"]["first_pass"]["denominator"], 65);
    let second = dashboard(&mut s, json!({"offset":64,"strata_offset":64}));
    assert_eq!(second["events"].as_array().unwrap().len(), 2);
    assert_eq!(second["report"]["backtests"].as_array().unwrap().len(), 1);
    assert_eq!(second["events"][1]["fresh"], false);
    assert_eq!(second["report"]["v1"]["first_pass"]["excluded"]["x63"], "expired");
    assert_eq!(second["report"]["v1"]["first_pass"]["denominator"], 65);
    let mut wrong = input("x63", true);
    wrong["organization"] = json!("beta");
    assert!(serde_json::from_value::<Req>(json!({"ObservationRecord":wrong})).is_err());
    std::fs::write(dir.0.join("members.toml"), "[[organization]]\nid=\"beta\"\ndepartments=[\"dept\"]\n")
        .unwrap();
    let data = dashboard(&mut s, json!({}));
    assert_eq!(data["report"]["samples"], 0);
    assert_eq!(data["live"]["retained"], 0);
    denied(root(&mut s, record(&input("a", true))));
}

#[test]
fn sampling_cursor_and_wal_errors_do_not_replace_the_verified_revision() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [mut row, _] = seed_operations(&mut s);
    let ts = row["sampled_ms"].as_u64().unwrap();
    row["revision"] = json!(2);
    row["sampled_ms"] = json!(ts - 1);
    assert!(matches!(root(&mut s, record(&row)), Resp::Err { code: abi::EINVAL, .. }));
    let path = dir.0.join("state.wal.jsonl");
    std::fs::rename(&path, dir.0.join("prev")).unwrap();
    std::fs::create_dir(&path).unwrap();
    row["sampled_ms"] = json!(ts);
    assert!(matches!(root(&mut s, record(&row)), Resp::Err { code: abi::EIO, .. }));
    assert!(s.is_halted());
    assert_eq!(s.operations.book.history("a").len(), 1);
}

fn scoped(s: &mut Service, params: Value) -> Value {
    let response = s.handle_uds(caller(1001), query(params));
    let mut value = serde_json::to_value(response).unwrap();
    assert!(value["Operations"].is_object(), "{value}");
    value["Operations"].take()
}

#[test]
fn restricted_sources_hide_global_sequences_and_cross_project_predecessors() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    for (event, predecessor) in [("c", "b"), ("d", "a")] {
        commit_after(&mut s, "a", event, Some(predecessor));
        let data = scoped(&mut s, json!({"event_id":event}));
        let expected = if predecessor == "a" { json!("a") } else { Value::Null };
        let missing = &data["live"]["missing_events"][0];
        assert_eq!(missing["event_id"], event);
        assert_eq!(missing["causal_id"], expected);
        ok(root(&mut s, record(&input(event, true))));
        let data = scoped(&mut s, json!({"event_id":event}));
        for key in ["events", "history"] {
            let source = &data[key][0]["source"];
            assert_eq!(source["event"]["event_id"], event);
            assert_eq!(source["event"]["causal_id"], expected);
            assert!(source.get("seq").is_none());
        }
    }
    // 未填报的前驱不能仅凭永久回执证明归属。
    commit(&mut s, "a", "untagged");
    commit_after(&mut s, "a", "e", Some("untagged"));
    ok(root(&mut s, record(&input("e", true))));
    assert!(matches!(
        root(&mut s, Req::WorkflowEventConfirm { subscriber: "reader".into(), cursor: 6 }),
        Resp::EventRetention { .. }
    ));
    drop(s);
    let mut s = dir.open();
    for event in ["c", "d", "e"] {
        let data = scoped(&mut s, json!({"event_id":event}));
        for key in ["events", "history"] {
            let src = &data[key][0]["source"];
            assert_eq!(src["event"]["event_id"], event);
            assert!(src.get("seq").is_none());
            assert_eq!(src["event"]["causal_id"], if event == "d" { json!("a") } else { Value::Null });
        }
    }
    let admin = dashboard(&mut s, json!({"event_id":"c"}));
    assert_eq!(admin["events"][0]["source"]["event"]["causal_id"], "b");
    assert_eq!(admin["events"][0]["source"]["seq"], 3);
}

#[test]
fn membership_outage_denies_reads_and_writes_without_revoking() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [row, _] = seed_operations(&mut s);
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    let pull = || Req::WorkflowEventPull { after: 0, limit: 20 };
    let check = |s: &mut Service| {
        let Resp::EventLog { entries, .. } = s.handle_uds(caller(1001), pull()) else { panic!("event log") };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].event.event_id, "a");
    };
    check(&mut s);
    let before = s.memberships.clone();
    std::fs::remove_file(&file).unwrap();
    use factory_core::governance::Action;
    for (req, action, target) in [
        (pull(), Action::MetricsRead, "events:read"),
        (record(&row), Action::ApproveOpsGate, "operations:record"),
        (Req::SpaceList, Action::MetricsRead, "space:read"),
    ] {
        let prior = s.audits.len();
        denied(s.handle_uds(caller(1001), req));
        assert_eq!(s.audits.len(), prior + 1);
        let audit = &s.audits[prior];
        assert_eq!((&audit.action, audit.target.as_str()), (&action, target));
        assert!(!audit.allowed && audit.actor == "ops" && audit.reason.contains("成员关系目录不可用"));
    }
    assert_eq!(s.memberships, before);
    assert!(s.revocations.entries().is_empty());
    std::fs::write(&file, &original).unwrap();
    check(&mut s);
    ok(s.handle_uds(caller(1001), record(&row)));
    drop(s);
    let mut s = dir.open();
    check(&mut s);
    std::fs::remove_file(&file).unwrap();
    drop(s);
    let mut s = dir.open();
    denied(root(&mut s, Req::SpaceList));
    std::fs::write(file, original).unwrap();
    check(&mut s);
}

#[test]
fn membership_outage_after_first_live_empty_file_survives_compaction() {
    let dir = TestDir::new();
    let file = dir.0.join("members.toml");
    std::fs::remove_file(&file).unwrap();
    let mut s = dir.open();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
    std::fs::write(&file, "membership = []").unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    std::fs::remove_file(file).unwrap();
    denied(root(&mut dir.open(), Req::SpaceList));
}

#[test]
fn membership_outage_then_explicit_empty_list_still_revokes() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    denied(root(&mut s, Req::SpaceList));
    std::fs::remove_dir(&file).unwrap();
    denied(root(&mut s, Req::SpaceList));
    assert!(s.revocations.entries().is_empty());
    std::fs::write(&file, "membership = []").unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
    assert_eq!(s.revocations.entries().len(), 3);
    drop(s);
    std::fs::write(file, original).unwrap();
    let s = dir.open();
    assert!(s.memberships.records().is_empty());
    assert!(s.audits.iter().any(|a| !a.allowed && a.actor == "ops" && a.reason.contains("revoked")));
}

#[test]
fn membership_outage_restart_then_clear_revokes_the_last_verified_posts() {
    for compact in [false, true] {
        let dir = TestDir::new();
        let file = dir.0.join("members.toml");
        let mut s = dir.open();
        let latest = std::fs::read_to_string(&file).unwrap().replace("policy_version = 1", "policy_version = 2");
        std::fs::write(&file, &latest).unwrap();
        assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
        if compact { s.wal.compact(&s.snapshot()).unwrap(); }
        drop(s);
        std::fs::remove_file(&file).unwrap();
        let mut s = dir.open();
        assert!(s.memberships.records().is_empty());
        denied(root(&mut s, Req::SpaceList));
        assert!(s.revocations.entries().is_empty());
        std::fs::write(&file, "membership=[]").unwrap();
        assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
        assert_eq!(s.revocations.entries().len(), 3);
        assert!(s.audits.iter().any(|a| !a.allowed && a.actor == "ops" && a.target == "membership:alpha:proj-a:ops"
            && a.reason.contains("revoked") && a.reason.contains("岗位变化")));
        std::fs::write(&file, latest).unwrap();
        assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
        assert!(s.memberships.records().is_empty());
        drop(s);
        assert!(dir.open().memberships.records().is_empty());
    }
}

#[test]
fn membership_outage_truncated_or_misspelled_directory_is_not_a_clear() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    let before = s.memberships.clone();
    for bad in ["", "# incomplete", "memberships=[]", "organization=[]", "[[organization]]\nid='alpha'",
        "[[organization]]\nid='alpha'\ndepartments=['dept']\nmemberships=[]", "[[membership]\n"] {
        std::fs::write(&file, bad).unwrap();
        let prior = s.audits.len();
        denied(s.handle_uds(caller(1001), Req::SpaceList));
        assert_eq!(s.audits.len(), prior + 1);
        assert!(!s.audits[prior].allowed && s.audits[prior].reason.contains("成员关系目录不可用"));
        assert!(s.revocations.entries().is_empty());
        assert_eq!(s.memberships, before);
        std::fs::write(&file, &original).unwrap();
        assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
        assert_eq!(s.memberships, before);
    }
}

#[test]
fn membership_outage_legacy_snapshot_and_wal_keep_revocations() {
    let dir = TestDir::new();
    let path = dir.0.join("state.json");
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let mut old = serde_json::to_value(dir.open().snapshot()).unwrap();
    old.as_object_mut().unwrap().remove("memberships_configured");
    old.as_object_mut().unwrap().remove("membership_baseline");
    std::fs::write(&path, old.to_string()).unwrap();
    assert!(matches!(root(&mut dir.open(), Req::SpaceList), Resp::Spaces(_)));
    let op = json!({"RevocationAdvance":{"organization":"alpha","space":"proj-a","principal":"ops","post":"ops","revoked_through":1}});
    std::fs::write(dir.0.join("state.wal.jsonl"), format!("{op}\n")).unwrap();
    let mut s = dir.open();
    denied(root(&mut s, Req::SpaceList));
    std::fs::write(file, original).unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
    assert_eq!(s.memberships.records().len(), 2);
    assert!(s.memberships.records().iter().all(|m| m.principal != "ops"));
}

#[test]
fn membership_outage_first_live_wal_failure_does_not_publish() {
    let dir = TestDir::new();
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    std::fs::remove_file(&file).unwrap();
    let mut s = dir.open();
    std::fs::create_dir(s.wal.wal_path()).unwrap();
    std::fs::write(file, original).unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Err { code: abi::EIO, .. }));
    assert!(s.is_halted() && s.memberships.records().is_empty());
}

#[test]
fn membership_outage_limits_diagnostics_and_keeps_the_last_good_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TestDir::new();
    let mut s = dir.open();
    let file = dir.0.join("members.toml");
    let original = std::fs::read(&file).unwrap();
    let before = s.memberships.clone();
    std::fs::write(&file, "[[membership]]\norganization='foreign-org'\nspace='b'\nprincipal='x'\npost='qa'\nnot_before=0\npolicy_version=1").unwrap();
    let resp = s.handle_uds(caller(1001), Req::SpaceList);
    assert!(matches!(&resp, Resp::Err { code: abi::EPERM, message } if !message.contains("foreign-org")), "{resp:?}");
    assert!(!s.audits.last().unwrap().reason.contains("foreign-org"));
    std::fs::write(&file, "membership = []").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
    denied(root(&mut s, Req::SpaceList));
    assert_eq!(s.memberships, before);
    assert!(s.revocations.entries().is_empty());
    std::fs::write(&file, original).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Spaces(_)));
}

#[test]
fn membership_outage_halts_on_failed_denial_audit() {
    let dir = TestDir::new();
    let mut s = dir.open();
    std::fs::remove_file(dir.0.join("members.toml")).unwrap();
    std::fs::create_dir(s.audit_log_path()).unwrap();
    assert!(matches!(root(&mut s, Req::SpaceList), Resp::Err { code: abi::EIO, .. }));
    assert!(s.is_halted());
    assert!(s.revocations.entries().is_empty());
}

#[test]
fn operations_membership_errors_and_own_audits_are_redacted() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [row, _] = seed_operations(&mut s);
    let file = dir.0.join("members.toml");
    let original = std::fs::read_to_string(&file).unwrap();
    let bad = r#"
[[organization]]
id="shadow-alpha"
departments=["other-dept"]
[[organization]]
id="shadow-beta"
departments=["other-dept"]
"#;
    std::fs::write(&file, format!("{original}{bad}")).unwrap();
    let resolve =
        serde_json::from_value(json!({"DelayResolve":{"event_id":"b","revision":1,"outcome":"x"}})).unwrap();
    for req in [query(json!({})), record(&row), resolve] {
        let response = s.handle_uds(caller(1001), req);
        assert!(
            matches!(&response, Resp::Err{code:abi::EPERM,message} if message=="成员关系目录不可用"),
            "{response:?}"
        );
    }
    std::fs::write(&file, original).unwrap();
    assert_eq!(scoped(&mut s, json!({}))["report"]["samples"], 1);
    let Resp::Audits(log) = s.handle_uds(caller(1001), Req::AuditList) else { panic!("missing audit") };
    assert_eq!(
        log.iter()
            .filter(|a| !a.allowed && a.target.starts_with("operations:") && a.reason == "成员关系目录不可用")
            .count(),
        3
    );
    let text = serde_json::to_string(&log).unwrap();
    for hidden in ["shadow-alpha", "shadow-beta", "other-dept", "members.toml", dir.0.to_str().unwrap()] {
        assert!(!text.contains(hidden), "{text}");
    }
}

#[test]
fn rejection_counts_ignore_caller_named_preflights() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    denied(s.handle_uds(
        caller(1002),
        Req::GovernanceCheck {
            action: factory_core::governance::Action::ApproveOpsGate,
            target: "observation:a".into(),
        },
    ));
    let data = scoped(&mut s, json!({"event_id":"a"}));
    assert_eq!(data["report"]["rejected"], 0);
}

#[test]
fn rejection_counts_include_authorized_missing_event_without_inventing_a_timestamp() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    commit(&mut s, "a", "c");
    let mut invalid = input("c", true);
    invalid["revision"] = json!(2);
    assert!(matches!(root(&mut s, record(&invalid)), Resp::Err { code: abi::EINVAL, .. }));
    let data = scoped(&mut s, json!({"event_id":"c"}));
    assert_eq!(data["report"]["missing_events"], 1);
    assert_eq!(data["report"]["rejected"], 1);
    assert_eq!(data["report"]["conflicts"], 0);
    let timed = scoped(&mut s, json!({"event_id":"c","start_ms":1}));
    assert!(timed["report"]["rejected"].is_null());
    assert!(timed["report"]["conflicts"].is_null());
    assert_eq!(scoped(&mut s, json!({"event_id":"a"}))["report"]["rejected"], 0);
    invalid["revision"] = json!(1);
    ok(root(&mut s, record(&invalid)));
    assert_eq!(scoped(&mut s, json!({"event_id":"c"}))["report"]["rejected"], 1);
}

#[test]
fn rejection_counts_survive_a_full_tail_of_read_authorizations() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [mut a, _] = seed_operations(&mut s);
    let tail = 2 * factory_toolbus::proxy::AUDIT_MEM_CAP;
    let original = std::fs::read(s.audit_log_path()).unwrap();
    for _ in 0..tail {
        let response = root(&mut s, Req::OperationsReport(Default::default()));
        assert!(matches!(response, Resp::Operations(_)));
    }
    // 原写入仍在同一文件中，只是超出启动时读取的范围。
    let log = std::fs::read(s.audit_log_path()).unwrap();
    assert!(!original.is_empty() && log.starts_with(&original));
    let reads = std::str::from_utf8(&log[original.len()..]).unwrap();
    assert_eq!(reads.lines().count(), tail);
    assert!(reads.lines().all(|line| line.contains("operations:report")));
    drop(s);
    let mut s = dir.open();
    a["actual_tokens"] = json!(10);
    assert!(matches!(root(&mut s, record(&a)), Resp::Err { code: abi::EINVAL, .. }));
    for _ in 0..2 {
        let data = scoped(&mut s, json!({"event_id":"a"}));
        assert_eq!(data["report"]["rejected"], 1);
        assert_eq!(data["report"]["conflicts"], 1);
        assert!(!s.operations.audit_gap);
        drop(s);
        s = dir.open();
    }
}

#[test]
fn rejection_counts_remain_unknown_after_recovery_without_audit_source() {
    let dir = TestDir::new();
    let mut s = dir.open();
    let [mut a, _] = seed_operations(&mut s);
    a["actual_tokens"] = json!(10);
    assert!(matches!(root(&mut s, record(&a)), Resp::Err { .. }));
    assert_eq!(scoped(&mut s, json!({}))["report"]["conflicts"], 1);
    let path = s.audit_log_path().to_owned();
    drop(s);
    std::fs::remove_file(&path).unwrap();
    let mut s = dir.open();
    for _ in 0..2 {
        let data = scoped(&mut s, json!({}));
        assert_eq!(data["report"]["samples"], 1);
        assert!(path.is_file());
        assert!(data["report"]["conflicts"].is_null());
        assert!(data["report"]["rejected"].is_null());
    }
    for request in [Req::AuditList, Req::EfficiencyReport] {
        let response = s.handle_uds(caller(1001), request);
        assert!(matches!(response, Resp::Audits(_) | Resp::Efficiency(_)));
        drop(s);
        s = dir.open();
        let data = scoped(&mut s, json!({"event_id":"a"}));
        assert_eq!(data["report"]["samples"], 1);
        assert_eq!(data["report"]["conflicts"], Value::Null);
        assert_eq!(data["report"]["rejected"], Value::Null);
    }
    // 后续真实写入及 WAL 压缩也不能修复已确认的缺口。
    for i in 0..17 {
        commit(&mut s, "a", &format!("fresh-{i}"));
    }
    let compacted: Value = serde_json::from_slice(&std::fs::read(dir.0.join("state.json")).unwrap()).unwrap();
    assert_eq!(compacted["operations"]["audit_gap"], true);
    drop(s);
    let mut s = dir.open();
    let report = dashboard(&mut s, json!({"event_id":"a"}));
    assert!(report["report"]["conflicts"].is_null());
    assert!(report["report"]["rejected"].is_null());
}

fn drop_last_committed(s: Service, target: &str) {
    let path = s.audit_log_path().to_owned();
    drop(s);
    let mut bytes = std::fs::read(&path).unwrap();
    let start = bytes[..bytes.len() - 1].iter().rposition(|&b| b == b'\n').unwrap() + 1;
    let last: Value = serde_json::from_slice(&bytes[start..]).unwrap();
    assert_eq!(last["record"]["target"], target);
    assert_eq!(last["record"]["reason"], "committed");
    bytes.truncate(start);
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn wal_receipts_survive_both_post_sync_crash_points_and_retries() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    commit(&mut s, "a", "c");
    let row = input("c", false);
    ok(s.handle_uds(caller(1001), record(&row)));
    let recorded = s.operations.stamps["c"][0].at_ms;
    drop_last_committed(s, "observation:c:1");
    let mut s = dir.open();
    let read = |s: &mut Service| scoped(s, json!({"event_id":"c"}))["receipts"].clone();
    let before = read(&mut s);
    assert_eq!(before, json!({"observation:c:1":{"actor":"ops","at_ms":recorded}}));
    ok(root(&mut s, record(&row)));
    assert_eq!(read(&mut s), before);
    let close = || {
        serde_json::from_value(json!({"DelayResolve":{"event_id":"c","revision":1,"outcome":"planned"}}))
            .unwrap()
    };
    ok(s.handle_uds(caller(1001), close()));
    let resolved = s.operations.delays["c"].resolution.as_ref().unwrap().at_ms;
    drop_last_committed(s, "delay:c:1");
    let mut s = dir.open();
    let after = read(&mut s);
    assert_eq!(
        after,
        json!({"observation:c:1":{"actor":"ops","at_ms":recorded},"delay:c:1":{"actor":"ops","at_ms":resolved}})
    );
    ok(s.handle_uds(caller(1001), close()));
    assert_eq!(read(&mut s), after);
    assert_eq!(scoped(&mut s, json!({"event_id":"b"}))["receipts"], json!({}));
    let log = std::fs::read_to_string(s.audit_log_path()).unwrap();
    assert!(!log.contains("observation:c:1") && !log.contains("delay:c:1"));
}

#[test]
fn expiry_is_scoped_and_includes_the_first_unpaged_event() {
    use factoryd::operations::TTL_MS;
    let dir = TestDir::new();
    let mut s = dir.open();
    let [a, b] = seed_operations(&mut s);
    // a、b、x00..x61 在第一页。x62 在第 65 条，10 分钟后首先过期。
    let earliest = factory_core::workflow::now_ms() - TTL_MS + 600_000;
    for i in 0..63 {
        let id = format!("x{i:02}");
        commit(&mut s, "b", &id);
        let mut row = input(&id, true);
        if i == 62 {
            row["occurred_ms"] = json!(earliest);
            row["sampled_ms"] = json!(earliest);
        }
        ok(root(&mut s, record(&row)));
    }
    let all = dashboard(&mut s, json!({}));
    assert_eq!(all["next_offset"], 64);
    assert_eq!(all["expires_at_ms"], earliest + TTL_MS + 1);
    assert_eq!(dashboard(&mut s, json!({"offset":64}))["expires_at_ms"], all["expires_at_ms"]);
    let mine = scoped(&mut s, json!({}));
    assert_eq!(mine["expires_at_ms"], a["sampled_ms"].as_u64().unwrap() + TTL_MS + 1);
    assert_eq!(dashboard(&mut s, json!({"project":"proj-a"}))["expires_at_ms"], mine["expires_at_ms"]);
    let timed = dashboard(&mut s, json!({"project":"proj-b","start_ms":earliest+1}));
    assert_eq!(timed["expires_at_ms"], b["sampled_ms"].as_u64().unwrap() + TTL_MS + 1);
    assert!(dashboard(&mut s, json!({"project":"no-project"}))["expires_at_ms"].is_null());
}

#[test]
fn historical_expiry_updates_failure_warning_and_page_freshness() {
    use factory_core::workflow::now_ms;
    use factoryd::operations::TTL_MS;
    let dir = TestDir::new();
    let mut s = dir.open();
    let [a, _] = seed_operations(&mut s);
    commit(&mut s, "b", "c");
    let mut failed = input("c", false);
    // 复审的 26 秒缩到 2 秒，仍走真实服务端时钟、授权和分发。
    let t = now_ms() - TTL_MS + 2_000;
    failed["occurred_ms"] = json!(t);
    failed["sampled_ms"] = json!(t);
    ok(root(&mut s, record(&failed)));
    failed["revision"] = json!(2);
    failed["sampled_ms"] = Value::Null;
    ok(root(&mut s, record(&failed)));
    let before = dashboard(&mut s, json!({"event_id":"c"}));
    assert_eq!(before["report"]["revision_failure_exclusion_warning"], true);
    assert_eq!(before["history"][0]["fresh"], true);
    let expiry = t + TTL_MS + 1;
    assert_eq!(before["expires_at_ms"], expiry);
    // 未展开历史时，汇总告警本身也依赖旧版本。受限或窗外查询不能受其影响。
    let all = dashboard(&mut s, json!({}));
    assert_eq!(all["expires_at_ms"], expiry);
    assert_eq!(all["history"], json!([]));
    let visible = a["sampled_ms"].as_u64().unwrap() + TTL_MS + 1;
    assert_eq!(scoped(&mut s, json!({}))["expires_at_ms"], visible);
    assert_eq!(dashboard(&mut s, json!({"start_ms":t+1}))["expires_at_ms"], visible);
    std::thread::sleep(std::time::Duration::from_millis(expiry.saturating_sub(now_ms()) + 5));
    let after = dashboard(&mut s, json!({"event_id":"c"}));
    assert_eq!(after["report"]["revision_failure_exclusion_warning"], false);
    assert_eq!(after["history"][0]["fresh"], false);
    assert_eq!(after["expires_at_ms"], Value::Null);
}

#[test]
fn historical_expiry_for_success_only_applies_to_displayed_history() {
    use factoryd::operations::TTL_MS;
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    commit(&mut s, "a", "d");
    let mut row = input("d", true);
    let t = factory_core::workflow::now_ms() - TTL_MS + 26_000;
    row["occurred_ms"] = json!(t);
    row["sampled_ms"] = json!(t);
    ok(root(&mut s, record(&row)));
    row["revision"] = json!(2);
    row["sampled_ms"] = Value::Null;
    ok(root(&mut s, record(&row)));
    let before = scoped(&mut s, json!({"event_id":"d"}));
    assert_eq!(before["report"]["revision_failure_exclusion_warning"], false);
    assert_eq!(before["expires_at_ms"], t + TTL_MS + 1);
    let page = scoped(&mut s, json!({"event_id":"d","history_offset":1}));
    assert_eq!(page["expires_at_ms"], Value::Null);
}

#[test]
fn same_project_ops_cannot_resolve_a_peers_delay() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    for id in ["owned", "delegated"] {
        commit(&mut s, "a", id);
        ok(s.handle_uds(caller(1001), record(&input(id, false))));
        let report = serde_json::to_value(s.handle_uds(caller(1005), query(json!({"event_id":id})))).unwrap();
        assert_eq!(report["Operations"]["events"][0]["delay"]["owner"], "ops");
        let close = || {
            serde_json::from_value(json!({"DelayResolve":{"event_id":id,"revision":1,"outcome":"planned"}}))
                .unwrap()
        };
        denied(s.handle_uds(caller(1005), close()));
        if id == "owned" {
            ok(s.handle_uds(caller(1001), close()));
        } else {
            ok(root(&mut s, close()));
        }
    }
    drop(s);
    let mut s = dir.open();
    for (id, actor) in [("owned", "ops"), ("delegated", "root")] {
        let d = scoped(&mut s, json!({"event_id":id}));
        let delay = &d["history"][0]["delay"];
        assert_eq!(delay["owner"], "ops");
        assert_eq!(delay["resolution"]["outcome"], "planned");
        assert_eq!(delay["resolution"]["actor"], actor);
        let receipt = &d["receipts"][format!("delay:{id}:1")];
        assert_eq!(receipt["actor"], actor);
        assert_eq!(receipt["at_ms"], delay["resolution"]["at_ms"]);
    }
}
