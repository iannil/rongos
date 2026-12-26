use super::*;
use serde_json::{json, Value};

const API: &str = "/api/v1/workbench";

// Pre-existing catalog and plan snapshots. All workbench operations go through factoryd.
fn fixture(dir: &Path) -> TestService {
    let mut s = new_service(dir, &dir.join("registry.json"));
    operations_fixture::seed_operations(&mut s);
    use factory_core::membership::{MembershipRecord, Term};
    s.memberships
        .add_membership(
            &s.spaces,
            MembershipRecord {
                principal: "editor".into(),
                organization: "alpha".into(),
                space: "proj-a".into(),
                post: "qa".into(),
                term: Term {
                    not_before: 0,
                    not_after: None,
                },
                policy_version: 1,
            },
        )
        .unwrap();
    s.tokens = TokenStore::from_entries(vec![
        (
            factory_toolbus::sha256::sha256_hex(b"editor-token"),
            "editor".into(),
            ActorRole::Architect,
        ),
        (
            factory_toolbus::sha256::sha256_hex(b"outside"),
            "outside".into(),
            ActorRole::Developer,
        ),
    ])
    .unwrap();
    for (id, version, provides, requires) in [
        ("screen", "1.0.0", vec!["ui@1"], vec!["bus@1"]),
        ("screen", "2.0.0", vec!["ui@1"], vec!["bus@2"]),
        ("bridge", "1.0.0", vec!["bus@1"], vec![]),
        ("loop", "1.0.0", vec!["bus@1"], vec!["ui@1"]),
    ] {
        let key = factory_core::market::version_key(id, version);
        let record = json!({"component_id":id,"version":version,"organization":"alpha","space_id":"proj-a",
            "category":"business","name":id,"artifact_digest":key,"interfaces":{"provides":provides,"requires":requires},
            "license":{"license_id":"test","text_ref":"license"},"entrypoint":"main.sh",
            "status":"controlled","registered_by":"author","at_ms":1});
        s.market
            .versions
            .insert(key, serde_json::from_value(record).unwrap());
    }
    s.rollouts
        .set_environment(
            serde_json::from_value(json!({"env_id":"east","organization":"alpha",
        "space_id":"proj-a","name":"测试区","stage":"test"}))
            .unwrap(),
        )
        .unwrap();
    s.rollouts.set_rollback_point(serde_json::from_value(json!({"point_id":"last","env_id":"east",
        "artifact_digest":"art1","version_label":"v1","verified":true,"verified_by":"qa","verified_at_ms":1})).unwrap()).unwrap();
    s.rollouts.submit_plan(serde_json::from_value(json!({"plan_id":"update","organization":"alpha",
        "space_id":"proj-a","env_id":"east","artifact_digest":"art2","version_label":"v2","change_diff":"<img src=x onerror=alert(1)>",
        "submitted_by":"author","approved_by":"","approved_at_ms":0,"approval_valid_until_ms":0,"rollback_point_id":"last",
        "target_state":{"env_id":"east","cluster":"c","network":"n","config":"cfg","storage":"s","database":"d"},
        "device_group":"edge","targets":["board-1"],"plan_digest":"","state":"draft"})).unwrap()).unwrap();
    s
}

// The happy-path client refreshes via BlueprintGet before each conditional edit.
// Race tests below deliberately retain an earlier sequence instead.
fn conditional(req: Value, read: impl FnOnce(Value) -> Value) -> Value {
    let Some((tag, args)) = req.as_object().and_then(|m| m.iter().next()) else {
        return req;
    };
    if !matches!(
        tag.as_str(),
        "BlueprintNodeAdd"
            | "BlueprintNodeMove"
            | "BlueprintNodeRemove"
            | "BlueprintEdgeConnect"
            | "BlueprintEdgeRemove"
            | "BlueprintLock"
            | "BlueprintValidate"
            | "BlueprintSave"
            | "BlueprintUndo"
            | "BlueprintReopen"
    ) {
        return req;
    }
    let bp = read(json!({"BlueprintGet":{"blueprint_id":args["blueprint_id"]}}));
    json!({"BlueprintEdit":{"expected_seq":bp["Blueprint"]["history"].as_array().unwrap().len(),"edit":req}})
}

#[test]
fn scoped_http_editor_and_cli_share_real_draft_and_read_only_plan() {
    let dir = temp_root();
    let (port, service) = spawn_service(fixture(&dir));
    let editor = Some("editor-token");
    let send = |token, body: &str| http_body(port, "POST", API, token, body);
    assert_eq!(send(None, "{").0, 401);
    assert_eq!(send(None, "\"MarketListing\"").0, 401);
    for body in [
        "{",
        r#"{"RolloutRollback":{"plan_id":"update","batch_id":"b"}}"#,
        r#"{"RolloutPlanApprove":{"plan_id":"update","valid_until_ms":9999999999999}}"#,
        r#"{"BlueprintDiff":{"blueprint_id":"demo","from_rev":0,"to_rev":1}}"#,
        r#"{"BlueprintNodeRemove":{"blueprint_id":"demo","node_id":"bridge","source":"cli"}}"#,
        r#"{"BlueprintEdit":{"expected_seq":1,"edit":{"RolloutRollback":{"plan_id":"update","batch_id":"b"}}}}"#,
        r#"{"BlueprintEdit":{"expected_seq":1,"edit":{"BlueprintUndo":{"blueprint_id":"demo","actor":"root"}}}}"#,
        r#"{"BlueprintEdit":{"expected_seq":1,"edit":{"BlueprintNodeRemove":{"blueprint_id":"demo","node_id":"n1","source":"cli"}}}}"#,
        r#"{"BlueprintMaterialize":{"blueprint_id":"demo"}}"#,
        r#"{"BlueprintUndo":{"blueprint_id":"demo","actor":"root"}}"#,
    ] {
        assert_eq!(send(editor, body).0, 400, "{body}");
    }
    let send_ok = |req: Value| {
        let (status, headers, body) = send(editor, &req.to_string());
        assert_eq!(status, 200, "{req} {body}");
        assert!(headers.to_lowercase().contains("cache-control: no-store"));
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let call = |req: Value| send_ok(conditional(req, send_ok));
    assert_eq!(
        call(json!("MarketListing"))["MarketListing"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let scope = json!({"organization":"alpha","space_id":"proj-a"});
    assert_eq!(
        call(json!({"RolloutPlans":scope}))["RolloutPlans"][0]["plan_id"],
        "update"
    );
    let view = json!({"RolloutPlanView":{"plan_id":"update"}});
    assert_eq!(send(Some("outside"), &view.to_string()).0, 403);
    assert_eq!(
        call(view)["RolloutPlanView"]["rollback_point"]["verified"],
        true
    );
    let create = json!({"BlueprintCreate":{"organization":"alpha","space_id":"proj-a","blueprint_id":"demo",
        "app_id":"app","line":"component","target":"edge_arm64"}});
    assert_eq!(send(Some("outside"), &create.to_string()).0, 403);
    assert_eq!(call(create)["Blueprint"]["provenance"]["source"], "canvas");
    let id = json!({"blueprint_id":"demo"});
    assert_eq!(
        send(Some("outside"), &json!({"BlueprintGet":id}).to_string()).0,
        403
    );
    let validate = || call(json!({"BlueprintValidate":id}))["BlueprintValidation"].clone();
    for name in ["screen", "bridge"] {
        call(
            json!({"BlueprintNodeAdd":{"blueprint_id":"demo","node_id":name,"component_id":name,"version":"1.0.0"}}),
        );
        assert_eq!(validate()["unlocked"][0], name);
        call(json!({"BlueprintLock":{"blueprint_id":"demo","node_id":name}}));
    }
    let edge = json!({"blueprint_id":"demo","from_node_id":"screen","to_node_id":"bridge","interface":"bus@1"});
    call(json!({"BlueprintEdgeConnect":edge}));
    let report = validate();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(
        call(json!({"BlueprintSave":id}))["BlueprintSaved"]["rev"],
        1
    );
    call(json!({"BlueprintEdgeRemove":edge}));
    let socket = PathBuf::from(format!(
        "ux-{}-{}.sock",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    start_uds(service.clone(), socket.clone());
    let run = |req: Value| run_factoryctl(&socket, &["workbench", "--json", &req.to_string()]);
    let cli = |req: Value| run(conditional(req, run));
    let undo = cli(json!({"BlueprintUndo":id}));
    assert_eq!(undo["Blueprint"]["draft"]["edges"][0]["interface"], "bus@1");
    call(json!({"BlueprintNodeMove":{"blueprint_id":"demo","node_id":"bridge","layout":"80,90"}}));
    call(json!({"BlueprintNodeRemove":{"blueprint_id":"demo","node_id":"bridge"}}));
    assert_eq!(validate()["ok"], false);
    call(json!({"BlueprintUndo":id}));
    call(json!({"BlueprintReopen":{"blueprint_id":"demo","rev":1}}));
    assert_eq!(validate()["lock_digest"], report["lock_digest"]);
    assert_eq!(
        call(json!({"BlueprintGet":id}))["Blueprint"]["draft"],
        undo["Blueprint"]["draft"]
    );
    assert_eq!(
        call(json!({"BlueprintList":scope}))["Blueprints"][0]["blueprint_id"],
        "demo"
    );
    // Exercise every write via peer-authenticated CLI, then read the result over HTTP.
    let other = json!({"blueprint_id":"cycle"});
    let created = cli(
        json!({"BlueprintCreate":{"organization":"alpha","space_id":"proj-a","blueprint_id":"cycle",
        "app_id":"second","line":"main","target":"cloud_linux"}}),
    );
    assert_eq!(created["Blueprint"]["provenance"]["source"], "cli");
    for name in ["screen", "loop"] {
        cli(
            json!({"BlueprintNodeAdd":{"blueprint_id":"cycle","node_id":name,"component_id":name,"version":"1.0.0"}}),
        );
        cli(json!({"BlueprintLock":{"blueprint_id":"cycle","node_id":name}}));
    }
    let forward = json!({"blueprint_id":"cycle","from_node_id":"screen","to_node_id":"loop","interface":"bus@1"});
    cli(json!({"BlueprintEdgeConnect":forward}));
    cli(
        json!({"BlueprintEdgeConnect":{"blueprint_id":"cycle","from_node_id":"loop","to_node_id":"screen","interface":"ui@1"}}),
    );
    assert_eq!(
        call(json!({"BlueprintValidate":other}))["BlueprintValidation"]["cycle"],
        true
    );
    assert_eq!(
        cli(json!({"BlueprintValidate":other}))["BlueprintValidation"]["ok"],
        false
    );
    let saved = cli(json!({"BlueprintSave":other}));
    cli(json!({"BlueprintEdgeRemove":forward}));
    cli(json!({"BlueprintNodeMove":{"blueprint_id":"cycle","node_id":"loop","layout":"55,42"}}));
    cli(json!({"BlueprintNodeRemove":{"blueprint_id":"cycle","node_id":"loop"}}));
    cli(json!({"BlueprintReopen":{"blueprint_id":"cycle","rev":1}}));
    assert_eq!(
        call(json!({"BlueprintGet":other}))["Blueprint"]["draft"],
        saved["BlueprintSaved"]["blueprint"]["draft"]
    );
    let diff = cli(json!({"BlueprintDiff":{"blueprint_id":"cycle","from_rev":1,"to_rev":0}}));
    assert_eq!(diff["BlueprintDiff"]["normalized_identical"], true);
    let svc = service.lock().unwrap();
    assert!(svc.rollouts.batches.is_empty());
    assert_eq!(
        svc.rollouts.plans["update"].state,
        factory_core::rollout::PlanState::Draft
    );
    drop(svc);
    std::fs::remove_file(socket).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

fn seeded_draft() -> (PathBuf, u16, Arc<Mutex<TestService>>) {
    let dir = temp_root();
    let mut s = fixture(&dir);
    for request in [
        json!({"BlueprintCreate":{"organization":"alpha","space_id":"proj-a","blueprint_id":"shared","app_id":"private-app","line":"component","target":"edge_arm64"}}),
        json!({"BlueprintNodeAdd":{"blueprint_id":"shared","node_id":"n1","component_id":"screen","version":"1.0.0"}}),
    ] {
        let result = operations_fixture::root(&mut s, serde_json::from_value(request).unwrap());
        assert!(
            matches!(result, factoryd::FactoryResponse::Blueprint(_)),
            "{result:?}"
        );
    }
    let (port, service) = spawn_service(s);
    (dir, port, service)
}

#[test]
fn reassigned_space_denies_old_draft_reads_and_undo() {
    use factory_core::membership::{MembershipRecord, MembershipStore, Term};
    let (dir, port, shared) = seeded_draft();
    let editor_audits = |s: &mut TestService| {
        let factoryd::FactoryResponse::Audits(rows) = s
            .handle_http(
                Some("Bearer editor-token"),
                factoryd::FactoryRequest::AuditList,
            )
            .unwrap()
        else {
            panic!()
        };
        rows
    };
    let before = {
        let mut s = shared.lock().unwrap();
        let edit =
            json!({"BlueprintNodeMove":{"blueprint_id":"shared","node_id":"n1","layout":"80,90"}});
        let moved = s
            .handle_http(
                Some("Bearer editor-token"),
                serde_json::from_value(edit).unwrap(),
            )
            .unwrap();
        assert!(
            matches!(moved, factoryd::FactoryResponse::Blueprint(_)),
            "{moved:?}"
        );
        let visible = editor_audits(&mut s);
        assert!(visible.iter().any(|a| a.reason.contains("private-app")));
        assert!(visible
            .iter()
            .any(|a| a.actor == "editor" && a.target == "blueprint:shared"));
        assert!(visible
            .iter()
            .any(|a| a.actor == "editor" && a.target == "blueprint:alpha:shared"));
        let mut current = MembershipStore::default();
        current.bind_department(&s.spaces, "beta", "dept").unwrap();
        current
            .add_membership(
                &s.spaces,
                MembershipRecord {
                    principal: "editor".into(),
                    organization: "beta".into(),
                    space: "proj-a".into(),
                    post: "qa".into(),
                    term: Term {
                        not_before: 0,
                        not_after: None,
                    },
                    policy_version: 1,
                },
            )
            .unwrap();
        s.memberships = current;
        s.blueprints.blueprints["shared"].clone()
    };
    let id = json!({"blueprint_id":"shared"});
    let (status, _, body) = http_body(
        port,
        "POST",
        API,
        Some("editor-token"),
        &json!({"BlueprintGet":id}).to_string(),
    );
    for seq in [0, before.history.len()] {
        let req = json!({"BlueprintEdit":{"expected_seq":seq,"edit":{"BlueprintUndo":id}}});
        assert_eq!(
            http_body(port, "POST", API, Some("editor-token"), &req.to_string()).0,
            403
        );
    }
    let preview = factoryd::FactoryRequest::PreviewList {
        blueprint_id: "shared".into(),
    };
    assert!(matches!(
        operations_fixture::root(&mut shared.lock().unwrap(), preview),
        factoryd::FactoryResponse::Err {
            code: abi::EPERM,
            ..
        }
    ));
    let mut s = shared.lock().unwrap();
    let undo = operations_fixture::root(
        &mut s,
        factoryd::FactoryRequest::BlueprintUndo {
            blueprint_id: "shared".into(),
        },
    );
    assert_eq!(
        (
            status,
            body.contains("private-app"),
            matches!(
                undo,
                factoryd::FactoryResponse::Err {
                    code: abi::EPERM,
                    ..
                }
            )
        ),
        (403, false, true)
    );
    assert_eq!(s.blueprints.blueprints["shared"], before);
    assert!(s
        .audits
        .iter()
        .rev()
        .take(5)
        .all(|a| !a.allowed && a.target.contains("shared")));
    // Both the dispatcher and handler audit the edit. Neither record belongs to beta.
    for a in editor_audits(&mut s) {
        assert!(
            !a.target.contains("shared") && !a.reason.contains("private-app"),
            "{a:?}"
        );
    }
    drop(s);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stale_layout_blocks_undo_and_validation() {
    let (dir, port, shared) = seeded_draft();
    let post = |body: Value| http_body(port, "POST", API, Some("editor-token"), &body.to_string());
    let id = json!({"blueprint_id":"shared"});
    let read = || {
        serde_json::from_str::<Value>(&post(json!({"BlueprintGet":id})).2).unwrap()["Blueprint"]
            .clone()
    };
    let opened = read();
    let stale = opened["history"].as_array().unwrap().len();
    let move_node =
        json!({"BlueprintNodeMove":{"blueprint_id":"shared","node_id":"n1","layout":"88,99"}});
    let moved = operations_fixture::root(
        &mut shared.lock().unwrap(),
        serde_json::from_value(move_node).unwrap(),
    );
    assert!(matches!(moved, factoryd::FactoryResponse::Blueprint(_)));
    let newer = read();
    let undo = json!({"BlueprintUndo":id});
    let check = json!({"BlueprintValidate":id});
    let guarded = |edit: Value| json!({"BlueprintEdit":{"expected_seq":stale,"edit":edit}});
    let results = [
        post(guarded(check.clone())).0,
        post(guarded(undo.clone())).0,
        post(check).0,
        post(undo).0,
    ];
    assert_eq!(results, [409, 409, 400, 400]);
    let socket = PathBuf::from(format!(
        "ux-stale-{}-{}.sock",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    start_uds(shared.clone(), socket.clone());
    let stale_undo = guarded(json!({"BlueprintUndo":id}));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_factoryctl"))
        .args(["--jsonl", "workbench", "--json", &stale_undo.to_string()])
        .env("RONGOS_FACTORY_SOCK", &socket)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["Err"]["code"],
        abi::EAGAIN
    );
    assert!(shared
        .lock()
        .unwrap()
        .audits
        .iter()
        .rev()
        .take(3)
        .all(|a| !a.allowed && a.reason.contains("重新打开")));
    std::fs::remove_file(socket).unwrap();
    assert_eq!(read(), newer);
    let current = newer["history"].as_array().unwrap().len();
    assert_eq!(
        post(json!({"BlueprintEdit":{"expected_seq":current,"edit":{"BlueprintUndo":id}}})).0,
        200
    );
    let restored = read();
    assert_eq!(restored["draft"], opened["draft"]);
    assert_eq!(post(stale_undo).0, 409);
    let add = json!({"BlueprintNodeAdd":{"blueprint_id":"shared","node_id":"n2","component_id":"bridge","version":"1.0.0"}});
    let seq = restored["history"].as_array().unwrap().len();
    assert_eq!(
        post(json!({"BlueprintEdit":{"expected_seq":seq,"edit":add}})).0,
        200
    );
    for edit in [json!({"BlueprintUndo":id}), json!({"BlueprintValidate":id})] {
        assert_eq!(
            post(json!({"BlueprintEdit":{"expected_seq":seq,"edit":edit}})).0,
            409
        );
    }
    assert_eq!(read()["draft"]["nodes"][1]["node_id"], "n2");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn unbound_project_denies_creation_and_listing_without_reserving_ids() {
    use factoryd::{FactoryRequest as Req, FactoryResponse as Resp};
    let dir = temp_root();
    let mut service = fixture(&dir);
    service.tokens = TokenStore::from_entries(vec![(
        factory_toolbus::sha256::sha256_hex(b"admin-token"),
        "tester".into(),
        ActorRole::Admin,
    )])
    .unwrap();
    let proposal = operations_fixture::root(
        &mut service,
        Req::BlueprintRecommend {
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            intent: "连接总线".into(),
            required_interfaces: vec!["bus@1".into()],
        },
    );
    let Resp::BlueprintProposal(proposal) = proposal else {
        panic!("{proposal:?}")
    };
    assert!(proposal.uncovered.is_empty());
    let from_proposal: Req = serde_json::from_value(json!({"BlueprintFromProposal":{
        "organization":"alpha","space_id":"proj-a","proposal_id":proposal.proposal_id,
        "blueprint_id":"generated","app_id":"app","line":"component","target":"edge_arm64"}}))
    .unwrap();
    let wal_before = std::fs::read(service.wal.wal_path()).unwrap();
    let bound = std::mem::take(&mut service.memberships);
    assert_eq!(
        service
            .memberships
            .organization_of(&service.spaces, "proj-a")
            .unwrap(),
        None
    );
    let (port, shared) = spawn_service(service);
    let post = |req: &Value| http_body(port, "POST", API, Some("admin-token"), &req.to_string());
    let create = json!({"BlueprintCreate":{"organization":"alpha","space_id":"proj-a","blueprint_id":"manual",
        "app_id":"app","line":"component","target":"edge_arm64"}});
    let list = json!({"BlueprintList":{"organization":"alpha","space_id":"proj-a"}});
    let created = post(&create).0;
    let generated = operations_fixture::root(&mut shared.lock().unwrap(), from_proposal.clone());
    let listed = post(&list).0;
    assert_eq!(
        (
            created,
            matches!(
                generated,
                Resp::Err {
                    code: abi::EPERM,
                    ..
                }
            ),
            listed
        ),
        (403, true, 403)
    );
    {
        let mut s = shared.lock().unwrap();
        assert!(s.blueprints.blueprints.is_empty());
        assert_eq!(std::fs::read(s.wal.wal_path()).unwrap(), wal_before);
        assert!(s.wal.load().unwrap().blueprints.blueprints.is_empty());
        assert!(s
            .audits
            .iter()
            .rev()
            .take(3)
            .all(|a| !a.allowed && a.target.starts_with("blueprint")));
        s.memberships = bound;
    }
    let (status, _, body) = post(&create);
    assert_eq!(status, 200, "{body}");
    let seq = serde_json::from_str::<Value>(&body).unwrap()["Blueprint"]["history"]
        .as_array()
        .unwrap()
        .len();
    assert!(matches!(
        operations_fixture::root(&mut shared.lock().unwrap(), from_proposal),
        Resp::Blueprint(_)
    ));
    let edit = json!({"BlueprintNodeAdd":{"blueprint_id":"manual","node_id":"n1","component_id":"bridge","version":"1.0.0"}});
    assert_eq!(
        post(&json!({"BlueprintEdit":{"expected_seq":seq,"edit":edit}})).0,
        200
    );
    let get = json!({"BlueprintGet":{"blueprint_id":"manual"}});
    assert_eq!(
        serde_json::from_str::<Value>(&post(&get).2).unwrap()["Blueprint"]["draft"]["nodes"][0]
            ["node_id"],
        "n1"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&post(&list).2).unwrap()["Blueprints"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    shared.lock().unwrap().memberships = Default::default();
    let (status, _, body) = post(&list);
    assert_eq!(status, 403);
    assert!(!body.contains("manual") && !body.contains("generated"));
    assert_eq!(post(&get).0, 403);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stale_edit_audit_failure_returns_eio_instead_of_conflict() {
    let (dir, _, shared) = seeded_draft();
    let mut s = shared.lock().unwrap();
    let before = s.blueprints.blueprints["shared"].clone();
    let audit = dir.join("audit.jsonl");
    std::fs::rename(&audit, dir.join("saved-audit.jsonl")).unwrap();
    std::fs::create_dir(&audit).unwrap();
    let response = operations_fixture::root(
        &mut s,
        factoryd::FactoryRequest::BlueprintEdit {
            expected_seq: 0,
            edit: json!({"BlueprintUndo":{"blueprint_id":"shared"}}),
        },
    );
    assert!(
        matches!(
            response,
            factoryd::FactoryResponse::Err { code: abi::EIO, .. }
        ),
        "{response:?}"
    );
    assert!(s.is_halted());
    assert_eq!(s.blueprints.blueprints["shared"], before);
    drop(s);
    std::fs::remove_dir_all(dir).unwrap();
}
