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

fn confirm(subscriber: &str, cursor: u64) -> Req {
    Req::WorkflowEventConfirm { subscriber: subscriber.into(), cursor }
}

#[test]
fn unrelated_caller_cannot_claim_or_pin_retention() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    let before = s.events.clone();
    for cursor in [2, 0] {
        let prior = s.audits.len();
        denied(s.handle_uds(caller(1002), confirm("reader-a", cursor)));
        assert_eq!(s.audits.len(), prior + 1);
        let audit = &s.audits[prior];
        assert!(!audit.allowed && audit.actor == "dev");
        assert_eq!(audit.target, format!("events:confirm:reader-a:{cursor}"));
    }
    assert_eq!(s.events, before);
    assert_eq!(pull(&mut s, 1001, 0, 20).0[0].event.event_id, "a");
    assert_eq!(pull(&mut s, 1004, 0, 20).0[0].event.event_id, "b");
    prune(&mut s, 1);
    denied(s.handle_uds(caller(1002), confirm("reader", 2)));
    assert_eq!(s.events.watermark(), 1);
}

fn manage(name: &str, owner: &str, org: &str) -> Req {
    serde_json::from_value(json!({"WorkflowEventRegister":{
        "subscriber":name, "owner":owner, "organization":org
    }})).unwrap()
}

fn read_page(name: &str, limit: u32) -> Req {
    serde_json::from_value(json!({"WorkflowEventRead":{"subscriber":name,"limit":limit}})).unwrap()
}

fn ack(name: &str, cursor: u64, receipt: &str) -> Req {
    serde_json::from_value(json!({"WorkflowEventAck":{
        "subscriber":name,"cursor":cursor,"receipt":receipt
    }})).unwrap()
}

fn page(s: &mut Service, name: &str, limit: u32) -> Value {
    let response = s.handle_uds(caller(1001), read_page(name, limit));
    let value = serde_json::to_value(response).unwrap();
    assert!(value["EventPage"].is_object(), "{value}");
    value["EventPage"].clone()
}

fn readers(s: &mut Service) {
    s.actors = ActorDirectory::from_entries(vec![
        (1001, "ops".into(), ActorRole::Developer),
        (1005, "peer".into(), ActorRole::Developer),
    ]).unwrap();
}

#[test]
fn managed_ack_requires_the_owners_contiguous_page_and_current_access() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    commit_after(&mut s, "a", "again", Some("b"));
    readers(&mut s);
    denied(s.handle_uds(caller(1001), manage("a", "ops", "alpha")));
    ok(root(&mut s, manage("a", "ops", "alpha")));
    denied(s.handle_uds(caller(1005), read_page("a", 1)));
    assert_eq!(pull(&mut s, 1001, 2, 1).1, 3);
    denied(s.handle_uds(caller(1001), confirm("a", 3)));
    denied(s.handle_uds(caller(1001), ack("a", 1, "missing")));
    let first = page(&mut s, "a", 64);
    assert_eq!(first["entries"].as_array().unwrap().len(), 1);
    assert_eq!(first["entries"][0]["event"]["event_id"], "a");
    assert_eq!(first["next_cursor"], 1);
    let receipt = first["receipt"].as_str().unwrap();
    let before = s.events.clone();
    denied(s.handle_uds(caller(1005), ack("a", 1, receipt)));
    for cursor in [0, 2, 3, u64::MAX] {
        denied(s.handle_uds(caller(1001), ack("a", cursor, receipt)));
    }
    assert_eq!(s.events, before);
    drop(s);
    let mut s = dir.open();
    denied(s.handle_uds(caller(1001), ack("a", 1, receipt))); // 角色已无推进权限
    readers(&mut s);
    authorize(&dir, "alpha", "proj-b");
    denied(s.handle_uds(caller(1001), ack("a", 1, receipt)));
    assert_eq!(s.events, before);
    authorize(&dir, "alpha", "dept");
    for _ in 0..2 {
        assert!(matches!(s.handle_uds(caller(1001), ack("a", 1, receipt)),
            Resp::EventRetention { watermark: 1 }));
    }
    assert_eq!(page(&mut s, "a", 1)["next_cursor"], 2);
    assert_eq!(s.events.watermark(), 1);
}

fn unregister(name: &str) -> Req {
    serde_json::from_value(json!({"WorkflowEventUnregister":{"subscriber":name}})).unwrap()
}

#[test]
fn legacy_subscribers_need_explicit_retirement_and_restart_at_watermark() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    prune(&mut s, 1);
    let mut old = serde_json::to_value(s.snapshot()).unwrap();
    old["events"].as_object_mut().unwrap().remove("managed");
    s.wal.compact(&serde_json::from_value(old).unwrap()).unwrap();
    drop(s);
    let mut s = dir.open();
    readers(&mut s);
    denied(s.handle_uds(caller(1001), read_page("reader", 1)));
    assert!(matches!(root(&mut s, manage("reader", "ops", "alpha")), Resp::Err { .. }));
    assert!(matches!(root(&mut s, confirm("behind", 0)), Resp::Err { .. }));
    denied(s.handle_uds(caller(1001), unregister("reader")));
    ok(root(&mut s, unregister("reader")));
    assert_eq!(s.events.watermark(), 1);
    ok(root(&mut s, manage("reader", "ops", "alpha")));
    let blocked = page(&mut s, "reader", 0);
    assert_eq!(blocked, json!({"entries":[],"next_cursor":1,"receipt":null}));
    assert!(matches!(root(&mut s, confirm("reader", 2)), Resp::Err { .. }));
    assert!(matches!(root(&mut s, confirm("admin", 2)), Resp::EventRetention { watermark: 1 }));
    ok(root(&mut s, unregister("reader")));
    assert_eq!(s.events.watermark(), 1);
    drop(s);
    let mut s = dir.open();
    assert!(matches!(root(&mut s, confirm("admin", 2)), Resp::EventRetention { watermark: 2 }));
    assert!(!s.is_halted());
}

#[test]
fn factoryctl_manages_a_page_over_a_peer_authenticated_socket() {
    use std::{io::Write, os::unix::net::UnixListener, process::{Command, Stdio}};
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    let uid = unsafe { libc::geteuid() };
    let owner = if uid == 0 {
        let file = dir.0.join("members.toml");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(file, text.replace("principal = \"ops\"", "principal = \"root\"")).unwrap();
        "root"
    } else {
        s.actors = ActorDirectory::from_entries(vec![(uid, "ops".into(), ActorRole::Admin)]).unwrap();
        "ops"
    };
    let socket = dir.0.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..6 {
            let (mut stream, _) = listener.accept().unwrap();
            let who = factoryd::cred::peer_caller(&stream).unwrap();
            let req = abi::read_msg(&mut stream).unwrap();
            let resp = s.handle_uds(who, req);
            abi::write_msg(&mut stream, &resp).unwrap();
        }
    });
    let cli = |args: &[&str], input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_factoryctl"))
            .env("RONGOS_FACTORY_SOCK", &socket)
            .args(["--jsonl", "events"]).args(args)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        writeln!(child.stdin.take().unwrap(), "{input}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert_eq!(cli(&["register", "archive", owner, "alpha"], ""), "Ok");
    assert_eq!(cli(&["pull", "0", "2"], "")["EventLog"]["next_cursor"], 2);
    let result = cli(&["read", "archive", "2"], "");
    assert_eq!(result["EventPage"]["next_cursor"], 1);
    let proof = result["EventPage"]["receipt"].as_str().unwrap();
    assert_eq!(cli(&["ack", "archive", "1"], proof)["EventRetention"]["watermark"], 1);
    assert_eq!(cli(&["unregister", "archive"], ""), "Ok");
    assert_eq!(cli(&["confirm", "legacy", "2"], "")["EventRetention"]["watermark"], 2);
    server.join().unwrap();
}

#[test]
fn retiring_slow_reader_does_not_let_fast_reader_prune_a_now_hidden_prefix() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    authorize(&dir, "alpha", "dept");
    for name in ["slow", "fast"] {
        ok(root(&mut s, manage(name, "ops", "alpha")));
    }
    let slow = page(&mut s, "slow", 1);
    let lost = page(&mut s, "fast", 1);
    let first = page(&mut s, "fast", 1);
    for wrong in [slow, lost] {
        denied(s.handle_uds(caller(1001), ack("fast", 1, wrong["receipt"].as_str().unwrap())));
    }
    let proof = first["receipt"].as_str().unwrap();
    assert!(matches!(s.handle_uds(caller(1001), ack("fast", 1, proof)),
        Resp::EventRetention { watermark: 0 }));
    let second = page(&mut s, "fast", 1);
    let next = second["receipt"].as_str().unwrap();
    denied(s.handle_uds(caller(1001), ack("fast", 1, proof)));
    ok(root(&mut s, unregister("slow")));
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let mut s = dir.open();
    readers(&mut s);
    authorize(&dir, "alpha", "proj-b");
    denied(s.handle_uds(caller(1001), ack("fast", 2, next)));
    assert_eq!(pull(&mut s, 0, 0, 2).0.len(), 2);
    authorize(&dir, "beta", "dept");
    denied(s.handle_uds(caller(1001), read_page("fast", 2)));
    denied(s.handle_uds(caller(1001), ack("fast", 2, next)));
    assert_eq!(s.events.watermark(), 0);
}

#[test]
fn managed_ack_rechecks_frozen_ownership_even_when_the_last_event_is_visible() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    authorize(&dir, "alpha", "dept");
    register(&mut s, "r", "release", "proj-a");
    commit(&mut s, "r", "before");
    commit_after(&mut s, "a", "tail", Some("before"));
    prune(&mut s, 2);
    ok(root(&mut s, unregister("reader")));
    ok(root(&mut s, manage("archive", "ops", "alpha")));
    let batch = page(&mut s, "archive", 0);
    assert_eq!(batch["next_cursor"], 4);
    let proof = batch["receipt"].as_str().unwrap();
    ok(root(&mut s, Req::SpaceArchive { space_id: "proj-r".into() }));
    register(&mut s, "r", "release", "proj-b");
    drop(s);
    let mut s = dir.open();
    readers(&mut s);
    let (old, cursor) = pull(&mut s, 1001, 2, 64);
    assert_eq!((old.len(), cursor, &old[0].event.causal_id), (1, 4, &None));
    denied(s.handle_uds(caller(1001), ack("archive", 4, proof)));
    assert_eq!(page(&mut s, "archive", 64)["next_cursor"], 2);
    assert_eq!(s.events.watermark(), 2);
    assert_eq!(pull(&mut s, 0, 2, 64).0.len(), 2);
}

#[test]
fn subscription_wal_failure_halts_without_publishing_or_disclosing_a_receipt() {
    for stage in ["register", "read", "ack", "unregister"] {
        let dir = TestDir::new();
        let mut s = dir.open();
        seed_operations(&mut s);
        readers(&mut s);
        if stage != "register" {
            ok(root(&mut s, manage("archive", "ops", "alpha")));
        }
        let (uid, req) = match stage {
            "register" => (0, manage("archive", "ops", "alpha")),
            "read" => (1001, read_page("archive", 64)),
            "ack" => {
                let batch = page(&mut s, "archive", 64);
                let receipt = batch["receipt"].as_str().unwrap();
                for path in [s.wal.wal_path(), s.audit_log_path()] {
                    assert!(!std::fs::read_to_string(path).unwrap().contains(receipt));
                }
                (1001, ack("archive", 1, receipt))
            }
            _ => (0, unregister("archive")),
        };
        let before = s.events.clone();
        let path = s.wal.wal_path().to_owned();
        std::fs::rename(&path, dir.0.join("saved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        let resp = s.handle_uds(caller(uid), req);
        assert!(matches!(resp, Resp::Err { code: abi::EIO, .. }), "{stage} {resp:?}");
        assert!(s.is_halted());
        assert_eq!(s.events, before);
        drop(s);
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(dir.0.join("saved"), &path).unwrap();
        assert_eq!(dir.open().events, before);
    }
}

fn change_wal(dir: &TestDir, key: &str, change: impl Fn(&mut Value) -> String) {
    let path = dir.0.join("state.wal.jsonl");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut lines = text.lines().map(String::from).collect::<Vec<_>>();
    let line = lines.iter_mut().find(|l| l.starts_with(&format!("{{\"{key}\":"))).unwrap();
    let mut value: Value = serde_json::from_str(line).unwrap();
    *line = change(&mut value[key]);
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

#[test]
fn managed_replay_rejects_a_different_event_at_the_same_cursor() {
    for damage in ["broken", "missing", "changed"] {
        let dir = TestDir::new();
        let mut s = dir.open();
        seed_operations(&mut s);
        readers(&mut s);
        ok(root(&mut s, manage("reader", "ops", "alpha")));
        let batch = page(&mut s, "reader", 1);
        assert_eq!(batch["entries"][0]["event"]["event_id"], "a");
        let receipt = batch["receipt"].as_str().unwrap();
        assert!(matches!(s.handle_uds(caller(1001), ack("reader", 1, receipt)),
            Resp::EventRetention { watermark: 1 }));
        let path = s.wal.wal_path().to_owned();
        let original = std::fs::read(&path).unwrap();
        drop(s);
        change_wal(&dir, "WorkflowEventCommit", |op| {
            assert_eq!(op["event"]["event_id"], "a");
            match damage {
                "broken" => "corrupt".into(),
                "missing" => String::new(),
                _ => {
                    op["event"]["digest"] = json!("different");
                    json!({"WorkflowEventCommit":op}).to_string()
                }
            }
        });
        let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
        let damaged = std::fs::read(&path).unwrap();
        if let Ok(state) = wal.load() {
            panic!("{damage}: watermark={} seq(b)={:?} body={:?}", state.events.watermark(),
                state.events.seq_of("b"), state.events.get(1));
        }
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
        std::fs::write(path, original).unwrap();
        assert_eq!(pull(&mut dir.open(), 1004, 0, 1).0[0].event.event_id, "b");
    }
}

#[test]
fn damaged_unregistration_cannot_restore_a_previous_owner_or_generation() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    ok(root(&mut s, manage("s", "ops", "alpha")));
    s.wal.compact(&s.snapshot()).unwrap();
    ok(root(&mut s, unregister("s")));
    let path = s.wal.wal_path().to_owned();
    let retired = std::fs::read(&path).unwrap();
    ok(root(&mut s, manage("s", "peer", "alpha")));
    let resp = s.handle_uds(caller(1005), read_page("s", 1));
    assert!(matches!(resp, Resp::EventPage { next_cursor: 1, .. }));
    let original = std::fs::read(&path).unwrap();
    drop(s);
    let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
    for data in [retired, original.clone()] {
        std::fs::write(&path, &data).unwrap();
        change_wal(&dir, "EventUnregister", |_| "corrupt".into());
        assert!(wal.load().is_err(), "注销损坏不得恢复旧负责人");
        std::fs::write(&path, &data).unwrap();
        change_wal(&dir, "EventUnregister", |op| {
            op["generation"] = json!("wrong-generation");
            json!({"EventUnregister":op}).to_string()
        });
        assert!(wal.load().is_err(), "注销不能作用于其他登记代次");
    }
    std::fs::write(&path, &original).unwrap();
    change_wal(&dir, "EventUnregister", |_| String::new());
    assert!(wal.load().is_err(), "重名登记重放失败不能跳过");
    std::fs::write(&path, &original).unwrap();
    let mut s = dir.open();
    readers(&mut s);
    denied(s.handle_uds(caller(1001), read_page("s", 1)));
    assert!(matches!(s.handle_uds(caller(1005), read_page("s", 1)), Resp::EventPage { .. }));
}

#[test]
fn managed_ack_checks_only_new_page_and_actual_prune_prefix() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    commit(&mut s, "a", "again");
    readers(&mut s);
    authorize(&dir, "alpha", "dept");
    for (name, limit) in [("slow", 0), ("middle", 1), ("fast", 2)] {
        ok(root(&mut s, manage(name, "ops", "alpha")));
        if limit != 0 {
            let batch = page(&mut s, name, limit);
            let req = ack(name, limit.into(), batch["receipt"].as_str().unwrap());
            assert!(matches!(s.handle_uds(caller(1001), req), Resp::EventRetention { watermark: 0 }));
        }
    }
    ok(root(&mut s, unregister("slow")));
    authorize(&dir, "alpha", "proj-a");
    let batch = page(&mut s, "fast", 1);
    assert_eq!(batch["next_cursor"], 3);
    let req = ack("fast", 3, batch["receipt"].as_str().unwrap());
    let result = s.handle_uds(caller(1001), req);
    assert!(matches!(result, Resp::EventRetention { watermark: 1 }), "{result:?}");
    assert_eq!(pull(&mut s, 0, 0, 2).0[0].event.event_id, "b");
}

#[test]
fn prior_page_cannot_be_replayed_into_an_identical_reregistration() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    ok(root(&mut s, manage("s", "ops", "alpha")));
    s.wal.compact(&s.snapshot()).unwrap();
    let path = s.wal.wal_path().to_owned();
    let old = page(&mut s, "s", 1);
    let old_delivery = std::fs::read(&path).unwrap();
    ok(root(&mut s, unregister("s")));
    ok(root(&mut s, manage("s", "ops", "alpha")));
    s.wal.compact(&s.snapshot()).unwrap();
    let new = page(&mut s, "s", 1);
    denied(s.handle_uds(caller(1001), ack("s", 1, old["receipt"].as_str().unwrap())));
    let new_delivery = std::fs::read(&path).unwrap();
    drop(s);
    let snapshot = dir.0.join("state.json");
    let wal = factory_core::wal::FactoryWal::new(snapshot.clone(), 32);
    std::fs::write(&path, old_delivery).unwrap();
    assert!(wal.load().is_err(), "相同正文、姓名、组织和页尾不能跨代接收交付");
    std::fs::write(&path, new_delivery).unwrap();
    let mut s = dir.open();
    readers(&mut s);
    s.wal.compact(&s.snapshot()).unwrap();
    let original = std::fs::read(&snapshot).unwrap();
    assert!(matches!(s.handle_uds(caller(1001), ack("s", 1, new["receipt"].as_str().unwrap())),
        Resp::EventRetention { watermark: 1 }));
    let ack_record = std::fs::read(&path).unwrap();
    drop(s);
    change_wal(&dir, "EventPageAck", |op| {
        op["generation"] = json!("wrong");
        json!({"EventPageAck":op}).to_string()
    });
    assert!(wal.load().is_err(), "错误代次的确认不得恢复");
    std::fs::write(&path, ack_record).unwrap();
    for field in ["body", "owner"] {
        let mut snap: Value = serde_json::from_slice(&original).unwrap();
        if field == "body" {
            snap["events"]["entries"][0]["digest"] = json!("changed");
        } else {
            snap["events"]["managed"]["s"]["owner"] = json!("peer");
        }
        std::fs::write(&snapshot, snap.to_string()).unwrap();
        assert!(wal.load().is_err(), "压缩页的正文或负责人损坏不得确认");
    }
    std::fs::write(snapshot, original).unwrap();
    assert_eq!(wal.load().unwrap().events.watermark(), 1);
}

#[test]
fn lost_first_registration_never_releases_the_slow_readers_history() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    for name in ["slow", "fast"] {
        ok(root(&mut s, manage(name, "ops", "alpha")));
    }
    let batch = page(&mut s, "fast", 1);
    let req = ack("fast", 1, batch["receipt"].as_str().unwrap());
    assert!(matches!(s.handle_uds(caller(1001), req), Resp::EventRetention { watermark: 0 }));
    let path = s.wal.wal_path().to_owned();
    let original = std::fs::read_to_string(&path).unwrap();
    drop(s);
    let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
    let altered = original.replacen("\"EventRegister\"", "\"EventRegistfr\"", 1);
    assert_ne!(original, altered);
    std::fs::write(&path, altered).unwrap();
    if let Ok(state) = wal.load() {
        panic!("slow={:?} watermark={} body={:?}", state.events.subscriber_cursor("slow"),
            state.events.watermark(), state.events.get(1));
    }
    std::fs::write(path, original).unwrap();
    let restored = wal.load().unwrap();
    assert_eq!(restored.events.subscriber_cursor("slow"), Some(0));
    assert_eq!(restored.events.get(1).unwrap().event_id, "a");
}

#[test]
fn admin_maintenance_also_checks_for_missing_managed_readers() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    ok(root(&mut s, manage("slow", "ops", "alpha")));
    assert!(matches!(root(&mut s, confirm("admin", 1)), Resp::EventRetention { watermark: 0 }));
    drop(s);
    let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
    assert_eq!(wal.load().unwrap().events.watermark(), 0);
    change_wal(&dir, "EventRegister", |_| String::new());
    assert!(wal.load().is_err());
}

#[test]
fn snapshot_cursor_alone_cannot_confirm_a_pending_page() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    readers(&mut s);
    for name in ["s", "t"] {
        ok(root(&mut s, manage(name, "ops", "alpha")));
    }
    let pending = page(&mut s, "s", 1);
    s.wal.compact(&s.snapshot()).unwrap();
    let other = page(&mut s, "t", 1);
    let req = ack("t", 1, other["receipt"].as_str().unwrap());
    assert!(matches!(s.handle_uds(caller(1001), req), Resp::EventRetention { watermark: 0 }));
    drop(s);
    let path = dir.0.join("state.json");
    let original = std::fs::read(&path).unwrap();
    let mut snap: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(snap["events"]["subscribers"]["s"], 0);
    snap["events"]["subscribers"]["s"] = json!(1);
    std::fs::write(&path, snap.to_string()).unwrap();
    let wal = factory_core::wal::FactoryWal::new(path.clone(), 32);
    if let Ok(state) = wal.load() {
        panic!("未确认页被裁剪: watermark={} body={:?}", state.events.watermark(), state.events.get(1));
    }
    std::fs::write(&path, original).unwrap();
    let mut s = dir.open();
    readers(&mut s);
    assert_eq!(s.events.watermark(), 0);
    let req = ack("s", 1, pending["receipt"].as_str().unwrap());
    assert!(matches!(s.handle_uds(caller(1001), req), Resp::EventRetention { watermark: 1 }));
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    assert_eq!(dir.open().events.watermark(), 1);
}

#[test]
fn damaged_last_registration_blocks_restart_before_admin_maintenance() {
    let dir = TestDir::new();
    let mut s = dir.open();
    seed_operations(&mut s);
    ok(root(&mut s, manage("slow", "ops", "alpha")));
    let path = s.wal.wal_path().to_owned();
    let original = std::fs::read_to_string(&path).unwrap();
    drop(s);
    let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
    for damaged_key in ["{\"EventRegister#:", "{\"UnknownOperation\":", "{\"EventRegistfr\":",
        "{\"EventRegister\"#", "{#EventRegister\":", "{\"Event{egister\":", "#\"EventRegister\":"] {
        let damaged = original.replacen("{\"EventRegister\":", damaged_key, 1);
        assert_ne!(damaged, original);
        std::fs::write(&path, &damaged).unwrap();
        if wal.load().is_ok() {
            let mut recovered = dir.open();
            let result = root(&mut recovered, confirm("admin", 1));
            panic!("{damaged_key}: 恢复损坏尾登记后管理员确认 {result:?}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
    }
    std::fs::write(path, original).unwrap();
    let mut recovered = dir.open();
    assert!(matches!(root(&mut recovered, confirm("admin", 1)), Resp::EventRetention { watermark: 0 }));
    assert_eq!(pull(&mut recovered, 1001, 0, 1).0[0].event.event_id, "a");
}

#[test]
fn ordinary_torn_wal_payload_is_not_a_subscription_tag() {
    let dir = TestDir::new();
    let wal = factory_core::wal::FactoryWal::new(dir.0.join("state.json"), 32);
    std::fs::write(wal.wal_path(), br#"{"SpaceCreate":{"id":"EventPageAck"#).unwrap();
    assert_eq!(wal.load().unwrap().events.watermark(), 0);
    std::fs::write(wal.wal_path(), br#"{"EventRegisterOther":{"id":"EventPageAck"#).unwrap();
    assert_eq!(wal.load().unwrap().events.watermark(), 0);
    for bad in [r##"#"SpaceCreate":{"id":"EventRegister"##,
        r##"#"EventRegisterOther":{"name":"EventRegister"}"##,
        r##"#"SpaceCreate":{"data":{"prior":"","subscriber":"a","registration":{}}}"##] {
        std::fs::write(wal.wal_path(), bad).unwrap();
        assert!(wal.load().is_ok(), "不得误拒普通正文: {bad}");
    }
    std::fs::write(wal.wal_path(), br#"  { "EventRegister" : {"subscriber":"slow"#).unwrap();
    assert!(wal.load().is_err());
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
