#[path = "common/knowledge.rs"]
mod fixture;
use factory_core::{
    governance::ActorRole,
    runtime::{MockRuntimeClient, RuntimeClient},
    space::{Space, SpaceKind},
    tickets::TicketParty,
};
use factory_toolbus::{
    proxy::{ToolExecError, ToolExecutor},
    ToolPlugin, ToolProxyRequest, ToolProxyResponse,
};
use factoryd::{
    auth::ActorDirectory, cred::UdsCaller, FactoryRequest as Req, FactoryResponse as Resp,
    FactoryService,
};
use fixture::*;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{fs, path::PathBuf};
#[derive(Default)]
struct Counter(AtomicUsize);
impl ToolExecutor for Counter {
    fn execute(
        &self,
        _: &ToolPlugin,
        _: &str,
        _: &Value,
        _: Option<&std::path::Path>,
    ) -> Result<Value, ToolExecError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(json!({"answer":42}))
    }
}
type Service = FactoryService<MockRuntimeClient, Counter>;
enum RetryScenario {
    Stopped,
    Stopping,
    InfoUnavailable,
    BothUnavailable,
    OversizedOnExit,
    ReapDuringLogs,
}
struct FinalWrite {
    scenario: RetryScenario,
    inner: MockRuntimeClient,
    file: PathBuf,
}
impl RuntimeClient for FinalWrite {
    fn spawn(&self, spec: &abi::AgentSpec) -> Result<u32, String> {
        self.inner.spawn(spec)
    }
    fn suspend(&self, aid: u32, deep: bool) -> Result<(), String> {
        self.inner.suspend(aid, deep)
    }
    fn resume(&self, aid: u32) -> Result<(), String> {
        self.inner.resume(aid)
    }
    fn info(&self, aid: u32) -> Result<abi::AgentInfo, String> {
        match self.scenario {
            RetryScenario::InfoUnavailable | RetryScenario::BothUnavailable => {
                return Err("info unavailable".into())
            }
            RetryScenario::OversizedOnExit => {
                fs::File::create(&self.file)
                    .unwrap()
                    .set_len(16 * 1024 * 1024 + 1)
                    .unwrap();
            }
            _ => {}
        }
        self.inner.info(aid)
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        if matches!(self.scenario, RetryScenario::BothUnavailable) {
            return Err("list unavailable".into());
        }
        if matches!(
            self.scenario,
            RetryScenario::Stopping | RetryScenario::InfoUnavailable
        ) {
            return Ok(self.inner.infos.lock().unwrap().values().cloned().collect());
        }
        self.inner.list()
    }
    fn logs(&self, aid: u32, n: usize) -> Result<String, String> {
        let result = self.inner.logs(aid, n);
        if matches!(self.scenario, RetryScenario::ReapDuringLogs) {
            assert_eq!(n, 40);
            fs::remove_file(&self.file).unwrap();
        }
        result
    }
    fn wait(&self, aid: u32) -> Result<abi::ExitStatus, String> {
        self.inner.wait(aid)
    }
    fn kill_tree(&self, aid: u32) -> Result<(), String> {
        fs::write(&self.file, b"v2").unwrap();
        self.inner.kill_tree(aid)
    }
}
#[test]
fn retry_records_final_workspace_after_stop_and_restart() {
    let r = Rig::new();
    let mut s = r.open();
    let file = r.0.join("workspaces/w/demo.rs");
    fs::write(&file, b"v1").unwrap();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    drop(s);
    let mut s = r.open_with(FinalWrite {
        scenario: RetryScenario::Stopped,
        inner: Default::default(),
        file: file.clone(),
    });
    s.runtime.inner.set_state(aid, abi::AgentState::Running);
    assert!(matches!(call(&mut s, 1, retry()), Resp::Workflow(_)));
    assert_eq!(fs::read(file).unwrap(), b"v2");
    let history = contexts(&mut s, "live");
    assert_eq!(
        history[0]["files"]["entries"][0]["sha256"],
        abi::sha256::sha256_hex(b"v1")
    );
    assert_eq!(
        history[1]["files"]["entries"][0]["sha256"],
        abi::sha256::sha256_hex(b"v2")
    );
    drop(s);
    assert_eq!(history, contexts(&mut r.open(), "live"));
}
#[test]
fn managed_retry_defers_while_old_agent_still_writes() {
    let r = Rig::new();
    let mut s = r.open();
    let file = r.0.join("workspaces/w/demo.rs");
    fs::write(&file, b"v1").unwrap();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    drop(s);
    let mut s = r.open_with(FinalWrite {
        inner: Default::default(),
        file: file.clone(),
        scenario: RetryScenario::Stopping,
    });
    s.runtime.inner.set_state(aid, abi::AgentState::Running);
    assert!(matches!(
        call(&mut s, 1, retry()),
        Resp::Err {
            code: abi::EAGAIN,
            ..
        }
    ));
    assert!(s.runtime.inner.spawned.lock().unwrap().is_empty());
    assert_eq!(contexts(&mut s, "live").as_array().unwrap().len(), 1);
    assert_eq!(*s.runtime.inner.killed_trees.lock().unwrap(), vec![aid]);
    assert!(!s.proxy.grants.contains_key(&aid));
    assert!(!s.snapshot().knowledge.live.contains_key(&aid));
    fs::write(file, b"v3").unwrap();
    s.runtime.inner.exit(aid, 0);
    assert!(matches!(call(&mut s, 1, retry()), Resp::Workflow(_)));
    assert_eq!(
        contexts(&mut s, "live")[1]["files"]["entries"][0]["sha256"],
        abi::sha256::sha256_hex(b"v3")
    );
}
struct Rig(PathBuf);
impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Rig {
    fn new() -> Self {
        let d = temp_root();
        fs::create_dir_all(d.join("tools")).unwrap();
        fs::write(
            d.join("tools/kb.toml"),
            r#"id = "kb-docs"
name = "kb-docs"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"
[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/"
[[methods]]
name = "kb_search"
kind = "read"
[methods.args_schema]
type = "object"
additionalProperties = false
[[methods]]
name = "kb_read"
kind = "read"
[methods.args_schema]
type = "object"
additionalProperties = false
"#,
        )
        .unwrap();
        fs::create_dir_all(d.join("workspaces/w")).unwrap();
        let mut members = String::from("[[organization]]\nid=\"alpha\"\ndepartments=[\"dept\"]\n");
        for (principal, space) in [("dev", "p"), ("peer", "p"), ("ops", "p"), ("outsider", "q")] {
            members.push_str(&format!("[[membership]]\norganization=\"alpha\"\nspace=\"{space}\"\nprincipal=\"{principal}\"\npost=\"dev\"\nnot_before=0\npolicy_version=1\n"));
        }
        fs::write(d.join("members.toml"), members).unwrap();
        let (bundle, digest) = write_bundle(&d, "org.example.kit", "1.0.0");
        let path = d.join("var/lib/rongos/apps/registry.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut reg = rongos_app::AppRegistry::load(&path).unwrap();
        reg.register(record(&d, "org.example.kit", bundle, "1.0.0", digest, true))
            .unwrap();
        reg.save_atomic(&path).unwrap();
        let r = Self(d);
        let mut s = r.open();
        for (id, kind, parent) in [
            ("dept", SpaceKind::Department, None),
            ("p", SpaceKind::Project, Some("dept")),
            ("q", SpaceKind::Project, Some("dept")),
        ] {
            ok(call(
                &mut s,
                0,
                Req::SpaceCreate(Space {
                    id: id.into(),
                    name: id.into(),
                    parent_id: parent.map(String::from),
                    kind,
                    quota: abi::Quota {
                        tokens: 1000000,
                        ..abi::Quota::unspecified()
                    },
                    shared_assets: vec![],
                    allowed_slots: vec![],
                }),
            ));
        }
        for (id, space) in [("case", "p"), ("open", "p"), ("foreign", "q")] {
            assert!(matches!(
                call(
                    &mut s,
                    0,
                    Req::TicketOpen {
                        id: id.into(),
                        space_id: space.into(),
                        reporter: "user".into(),
                        reporter_party: TicketParty::EndUser,
                        title: "private".into(),
                        detail: "key=TOPSECRET".into()
                    }
                ),
                Resp::Ticket(_)
            ));
            if id != "open" {
                assert!(matches!(
                    call(
                        &mut s,
                        0,
                        Req::TicketResolve {
                            id: id.into(),
                            resolution: "已回退 private TOPSECRET".into()
                        }
                    ),
                    Resp::Ticket(_)
                ));
            }
        }
        r
    }
    fn open(&self) -> Service {
        self.open_with(MockRuntimeClient::default())
    }
    fn open_with<R: RuntimeClient + 'static>(&self, runtime: R) -> FactoryService<R, Counter> {
        let d = &self.0;
        let mut s = FactoryService::with_executor(
            runtime,
            Counter::default(),
            d.join("state.json"),
            d.join("audit.jsonl"),
            d.join("spaces"),
            d.join("tools"),
            d.join("shared"),
            d.join("workspaces"),
        )
        .unwrap()
        .with_memberships(&d.join("members.toml"))
        .unwrap();
        s.actors = ActorDirectory::from_entries(vec![
            (1, "dev".into(), ActorRole::Developer),
            (2, "peer".into(), ActorRole::Architect),
            (3, "ops".into(), ActorRole::OpsEngineer),
            (4, "outsider".into(), ActorRole::Architect),
            (5, "outsider".into(), ActorRole::OpsEngineer),
        ])
        .unwrap();
        s.proc_dir = d.join("proc");
        fs::create_dir_all(&s.proc_dir).unwrap();
        s.app_registry_path = d.join("var/lib/rongos/apps/registry.json");
        s.reload_enabled_apps().unwrap();
        s
    }
}
fn call<R: RuntimeClient + 'static>(
    s: &mut FactoryService<R, Counter>,
    uid: u32,
    req: Req,
) -> Resp {
    s.handle_uds(
        UdsCaller {
            uid,
            gid: uid,
            pid: Some(41),
        },
        req,
    )
}
fn ok(r: Resp) {
    assert!(matches!(r, Resp::Ok), "{r:?}")
}
fn reject(r: Resp) {
    assert!(matches!(r, Resp::Err { .. }), "{r:?}")
}
fn change(kind: &str, v: u64, op: Value) -> Value {
    json!({"KnowledgeChange":{"organization":"alpha","space_id":"p","kind":kind,"id":"policy","version":v,"op":op}})
}
fn edit(resource: &str, ticket: Option<&str>) -> Value {
    json!({"edit":{"app_id":"org.example.kit","resource":resource,"ticket":ticket}})
}
fn send<R: RuntimeClient + 'static>(
    s: &mut FactoryService<R, Counter>,
    uid: u32,
    v: Value,
) -> Resp {
    call(s, uid, serde_json::from_value(v).unwrap())
}
fn list(s: &mut Service) -> Value {
    let r = send(
        s,
        1,
        json!({"KnowledgeList":{"organization":"alpha","space_id":"p"}}),
    );
    let val = serde_json::to_value(r).unwrap();
    assert!(val["KnowledgeVersions"].is_array(), "{val}");
    val["KnowledgeVersions"].clone()
}
fn publish(s: &mut Service, kind: &str, v: u64, resource: &str) {
    for (uid, op) in [
        (1, edit(resource, (kind == "skill").then_some("case"))),
        (1, json!("test")),
        (2, json!("approve")),
        (3, json!("enable")),
    ] {
        ok(send(s, uid, change(kind, v, op)));
    }
}
#[test]
fn version_review_scope_and_redaction_survive_restart() {
    let r = Rig::new();
    let mut s = r.open();
    let draft = change("skill", 1, edit("plan", Some("case")));
    for id in ["open", "foreign", "missing"] {
        reject(send(&mut s, 1, change("skill", 1, edit("plan", Some(id)))));
    }
    for uid in [4, 3, 0] {
        reject(send(&mut s, uid, draft.clone()));
    }
    let mut wrong = draft.clone();
    wrong["KnowledgeChange"]["organization"] = json!("beta");
    reject(send(&mut s, 0, wrong.clone()));
    reject(send(&mut s, 1, wrong));
    assert_eq!(list(&mut s), json!([]));
    ok(send(&mut s, 2, draft.clone()));
    ok(send(&mut s, 2, draft));
    reject(send(
        &mut s,
        2,
        change("skill", 1, edit("next", Some("case"))),
    ));
    reject(send(&mut s, 2, change("skill", 1, json!("approve"))));
    let mut forged = change("skill", 1, json!("test"));
    forged["KnowledgeChange"]["passed"] = json!(true);
    assert!(serde_json::from_value::<Req>(forged).is_err());
    ok(send(&mut s, 2, change("skill", 1, json!("test"))));
    reject(send(&mut s, 2, change("skill", 1, json!("approve"))));
    reject(send(&mut s, 3, change("skill", 1, json!("enable"))));
    ok(send(
        &mut s,
        1,
        change("skill", 2, edit("bad", Some("case"))),
    ));
    reject(send(&mut s, 1, change("skill", 2, json!("test"))));
    reject(send(&mut s, 2, change("skill", 2, json!("approve"))));
    publish(&mut s, "skill", 3, "plan");
    publish(&mut s, "skill", 4, "next");
    ok(send(&mut s, 3, change("skill", 3, json!("rollback"))));
    drop(s);
    let mut s = r.open();
    let versions = list(&mut s);
    assert_eq!(versions[2]["approved_by"], "peer");
    assert_eq!(versions[2]["enabled_by"], "ops");
    assert_eq!(versions[2]["active"], true);
    assert_eq!(versions[3]["active"], false);
    assert!(!versions.to_string().contains("TOPSECRET"));
    ok(send(&mut s, 3, change("skill", 3, json!("disable"))));
    assert_eq!(list(&mut s)[2]["active"], false);
    reject(send(
        &mut s,
        4,
        json!({"KnowledgeList":{"organization":"alpha","space_id":"p"}}),
    ));
}
fn create(r: &Rig, s: &mut Service, id: &str) -> u32 {
    let resp = call(
        s,
        1,
        Req::WorkflowCreate {
            id: id.into(),
            space_id: "p".into(),
            title: "demo".into(),
            description: "private".into(),
            workspace: r.0.join("workspaces/w").display().to_string(),
            line: None,
        },
    );
    if let Resp::Workflow(w) = &resp {
        if let factory_core::workflow::WorkItemStatus::Running { aid } = w.status {
            export(s, aid);
            return aid;
        }
    }
    panic!("{resp:?}")
}
fn contexts<R: RuntimeClient + 'static>(s: &mut FactoryService<R, Counter>, id: &str) -> Value {
    let req = json!({"KnowledgeHistory":{"organization":"alpha","space_id":"p","workflow_id":id}});
    reject(send(s, 4, req.clone()));
    let val = serde_json::to_value(send(s, 1, req)).unwrap();
    assert!(val["KnowledgeContexts"].is_array(), "{val}");
    val["KnowledgeContexts"].clone()
}
fn invoke(s: &mut Service, aid: u32, method: &str) -> ToolProxyResponse {
    let resp = call(
        s,
        0,
        Req::ToolProxy(ToolProxyRequest::Invoke {
            aid,
            slot: "kb.docs".into(),
            method: method.into(),
            arguments: json!({}),
        }),
    );
    match resp {
        Resp::ToolProxy(x) => x,
        _ => panic!("{resp:?}"),
    }
}
#[test]
fn actual_dispatch_pins_versions_and_recovery_does_not_rebind() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    fs::write(r.0.join("workspaces/w/demo.rs"), "v1").unwrap();
    let aid = create(&r, &mut s, "wf");
    let prompt = s.runtime.spawned.lock().unwrap()[0]
        .args
        .last()
        .unwrap()
        .clone();
    assert!(
        prompt.contains("核实原始证据")
            && prompt.contains("policy@1")
            && !prompt.contains("TOPSECRET"),
        "{prompt}"
    );
    assert!(prompt.contains("已回退"), "{prompt}");
    publish(&mut s, "skill", 2, "next");
    let second = create(&r, &mut s, "wf2");
    assert!(s.runtime.spawned.lock().unwrap()[1]
        .args
        .last()
        .unwrap()
        .contains("复测"));
    let old = contexts(&mut s, "wf");
    assert_eq!(old[0]["skills"][0]["version"], 1);
    assert_eq!(old[0]["actor"], "dev");
    assert_eq!(old[0]["aid"], aid);
    assert_eq!(old[0]["files"]["entries"][0]["path"], "demo.rs");
    assert_eq!(old[0]["tools"]["kb.docs"]["version"], "0.1.0");
    assert_eq!(contexts(&mut s, "wf2")[0]["aid"], second);
    drop(s);
    let mut s = r.open();
    assert_eq!(contexts(&mut s, "wf"), old);
    assert!(matches!(
        invoke(&mut s, aid, "kb_search"),
        ToolProxyResponse::Result { .. }
    ));
    drop(s);
    let path = r.0.join("tools/kb.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)
            .unwrap()
            .replace("127.0.0.1:1/", "127.0.0.1:2/"),
    )
    .unwrap();
    let mut s = r.open();
    assert!(matches!(
        invoke(&mut s, aid, "kb_search"),
        ToolProxyResponse::Err { .. }
    ));
    assert_eq!(s.proxy.executor.0.load(Ordering::SeqCst), 0);
}

fn denied(s: &mut Service, aid: u32, method: &str, detail: &str) {
    let before = s.proxy.executor.0.load(Ordering::SeqCst);
    let reply = invoke(s, aid, method);
    assert_eq!(
        s.proxy.executor.0.load(Ordering::SeqCst),
        before,
        "执行前必须拦截"
    );
    assert!(
        matches!(&reply,ToolProxyResponse::Err{code:abi::EPERM,message} if message.contains(detail)),
        "{reply:?}"
    );
}
#[test]
fn mandatory_rules_follow_live_scope_before_execution() {
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "old");
    publish(&mut s, "rule", 1, "block");
    denied(&mut s, aid, "kb_search", "R-1");
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    assert_eq!(s.proxy.executor.0.load(Ordering::SeqCst), 1);
    publish(&mut s, "rule", 2, "other");
    denied(&mut s, aid, "kb_read", "policy@2");
    ok(send(&mut s, 3, change("rule", 1, json!("rollback"))));
    drop(s);
    let mut s = r.open();
    denied(&mut s, aid, "kb_search", "policy@1");
    let path =
        r.0.join("Applications/org.example.kit.app/Contents/Rules/block.json");
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"{}").unwrap();
    assert!(s.reload_enabled_apps().is_err());
    denied(&mut s, aid, "kb_read", "不可用");
    fs::remove_file(&path).unwrap();
    denied(&mut s, aid, "kb_read", "不可用");
    fs::write(path, original).unwrap();
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    let registry = s.app_registry_path.clone();
    let raw = fs::read(&registry).unwrap();
    let mut reg = rongos_app::AppRegistry::load(&registry).unwrap();
    reg.apps.get_mut("org.example.kit").unwrap().enabled = false;
    reg.save_atomic(&registry).unwrap();
    denied(&mut s, aid, "kb_read", "不可用");
    fs::write(registry, raw).unwrap();
    let audit = fs::read_to_string(r.0.join("audit.jsonl")).unwrap();
    assert!(audit.contains("R-1") && audit.contains("policy@2") && !audit.contains("TOPSECRET"));
    let members = r.0.join("members.toml");
    fs::write(
        &members,
        fs::read_to_string(&members)
            .unwrap()
            .replace("principal=\"dev\"", "principal=\"revoked\""),
    )
    .unwrap();
    denied(&mut s, aid, "kb_read", "不可用");
}

fn export(s: &Service, aid: u32) {
    let spawned = s.runtime.spawned.lock().unwrap();
    let spec = spawned.last().unwrap();
    let mut text = format!("aid={aid}\npid=41\n");
    for (key, value) in &spec.labels {
        text.push_str(&format!("label.{key}={value}\n"));
    }
    fs::write(s.proc_dir.join(aid.to_string()), text).unwrap();
}
#[test]
fn reused_aid_and_stale_wal_do_not_inherit_tools() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "rule", 1, "block");
    let aid = create(&r, &mut s, "live");
    let path = s.proc_dir.join(aid.to_string());
    fs::write(&path, "pid=41\nlabel.rongos.task=other\n").unwrap();
    let resp = call(
        &mut s,
        0,
        Req::ToolProxy(ToolProxyRequest::Invoke {
            aid,
            slot: "kb.docs".into(),
            method: "kb_read".into(),
            arguments: json!({}),
        }),
    );
    assert!(
        matches!(
            resp,
            Resp::Err {
                code: abi::EPERM,
                ..
            } | Resp::ToolProxy(ToolProxyResponse::Err { .. })
        ),
        "{resp:?}"
    );
    assert_eq!(s.proxy.executor.0.load(Ordering::SeqCst), 0);
    export(&s, aid);
    drop(s);
    let wal = r.0.join("state.wal.jsonl");
    let mut lines = String::new();
    for l in fs::read_to_string(&wal).unwrap().lines() {
        let mut row: Value = serde_json::from_str(l).unwrap();
        if let Some(g) = row.get_mut("ToolGrant") {
            g.as_object_mut().unwrap().remove("context");
        }
        lines.push_str(&format!("{row}\n"));
    }
    fs::write(wal, lines).unwrap();
    let mut s = r.open();
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Err { .. }
    ));
}
#[test]
fn retry_preflight_and_stage_history() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    let path =
        r.0.join("Applications/org.example.kit.app/Contents/Skills/plan.json");
    let original = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    s.runtime.set_state(aid, abi::AgentState::Running);
    let req = Req::WorkflowRetryStage { id: "live".into() };
    reject(call(&mut s, 1, req.clone()));
    assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
    assert!(s.proxy.grants.contains_key(&aid));
    fs::write(&path, original).unwrap();
    publish(&mut s, "skill", 2, "next");
    assert!(matches!(call(&mut s, 1, req), Resp::Workflow(_)));
    s.runtime.exit(2, 0);
    assert!(matches!(
        call(
            &mut s,
            1,
            Req::WorkflowAdvance {
                id: "live".into(),
                artifact: None
            }
        ),
        Resp::Workflow(_)
    ));
    let history = contexts(&mut s, "live");
    assert_eq!(history[0]["skills"][0]["version"], 1);
    assert_eq!(history[1]["skills"][0]["version"], 2);
    assert_eq!(history[2]["skills"], json!([]));
    assert!(!s.runtime.spawned.lock().unwrap()[2]
        .args
        .last()
        .unwrap()
        .contains("policy@"));
    drop(s);
    assert_eq!(contexts(&mut r.open(), "live"), history);
}
#[test]
fn corrupt_mandatory_record_cannot_silently_drop_policy() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "rule", 1, "block");
    drop(s);
    let wal = r.0.join("state.wal.jsonl");
    let original = fs::read_to_string(&wal).unwrap();
    let broken = original.replace("\"op\":\"enable\"", "\"op\":\"broken\"");
    assert_ne!(broken, original);
    fs::write(&wal, broken).unwrap();
    assert!(
        factory_core::wal::FactoryWal::new(r.0.join("state.json"), 32)
            .load()
            .is_err()
    );
}

#[test]
fn factoryctl_roundtrip_over_peer_authenticated_socket() {
    use std::{
        os::unix::net::UnixListener,
        process::Command,
        sync::{Arc, Mutex},
    };
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "cli-history");
    drop(s);
    let mut s = r.open();
    let socket = r.0.join("k.sock");
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        let path = r.0.join("members.toml");
        fs::write(
            &path,
            fs::read_to_string(&path)
                .unwrap()
                .replace("principal=\"dev\"", "principal=\"root\""),
        )
        .unwrap();
    } else {
        s.actors =
            ActorDirectory::from_entries(vec![(uid, "dev".into(), ActorRole::Developer)]).unwrap();
    }
    let service = Arc::new(Mutex::new(s));
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let who = factoryd::cred::peer_caller(&stream).unwrap();
            let req = abi::read_msg(&mut stream).unwrap();
            let response = factoryd::handle_uds_unlocked(&service, who, req);
            abi::write_msg(&mut stream, &response).unwrap();
        }
    });
    let cli = |command: &str, value: Value| {
        let out = Command::new(env!("CARGO_BIN_EXE_factoryctl"))
            .env("RONGOS_FACTORY_SOCK", &socket)
            .args([
                "--jsonl",
                "knowledge",
                command,
                "--json",
                &value.to_string(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    assert_eq!(
        cli(
            "change",
            change("rule", 1, edit("block", None))["KnowledgeChange"].clone()
        ),
        "Ok"
    );
    assert_eq!(
        cli("list", json!({"organization":"alpha","space_id":"p"}))["KnowledgeVersions"][0]
            ["edited_by"],
        if uid == 0 { "root" } else { "dev" }
    );
    let history = cli(
        "history",
        json!({"organization":"alpha","space_id":"p","workflow_id":"cli-history"}),
    );
    assert_eq!(history["KnowledgeContexts"][0]["aid"], aid);
    assert_eq!(history["KnowledgeContexts"][0]["actor"], "dev");
    server.join().unwrap();
}
#[test]
fn direct_dispatch_and_absent_method() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    publish(&mut s, "rule", 1, "block");
    let req = Req::DispatchTask {
        space_id: "p".into(),
        role: factory_core::roles::RoleKind::AiReq,
        workspace: r.0.join("workspaces/w").display().to_string(),
        prompt: "demo".into(),
        extra_quota: None,
        line: None,
    };
    reject(call(&mut s, 4, req.clone()));
    assert!(matches!(
        call(&mut s, 1, req),
        Resp::Dispatched { aid: 1, .. }
    ));
    export(&s, 1);
    assert!(s.runtime.spawned.lock().unwrap()[0]
        .args
        .last()
        .unwrap()
        .contains("policy@1"));
    denied(&mut s, 1, "kb_search", "R-1");
    let direct = s.proxy.handle(
        &s.tools,
        ToolProxyRequest::Invoke {
            aid: 1,
            slot: "kb.docs".into(),
            method: "kb_search".into(),
            arguments: json!({}),
        },
    );
    assert!(matches!(direct, ToolProxyResponse::Err { .. }));
    ok(send(&mut s, 1, change("rule", 2, edit("typo", None))));
    reject(send(&mut s, 1, change("rule", 2, json!("test"))));
}

#[test]
fn reused_release_cannot_inherit_another_projects_history_or_ticket() {
    let r = Rig::new();
    let mut s = r.open();
    let release = |project: &str| {
        Req::SpaceCreate(Space {
            id: "rel".into(),
            kind: SpaceKind::Release,
            name: "R".into(),
            parent_id: Some(project.into()),
            quota: abi::Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        })
    };
    ok(call(&mut s, 0, release("p")));
    assert!(matches!(
        call(
            &mut s,
            0,
            Req::TicketOpen {
                id: "old".into(),
                space_id: "rel".into(),
                reporter: "user".into(),
                reporter_party: TicketParty::EndUser,
                title: "title".into(),
                detail: "body".into()
            }
        ),
        Resp::Ticket(_)
    ));
    assert!(matches!(
        call(
            &mut s,
            0,
            Req::TicketResolve {
                id: "old".into(),
                resolution: "done".into()
            }
        ),
        Resp::Ticket(_)
    ));
    let mut draft = change("skill", 1, edit("plan", Some("old")));
    draft["KnowledgeChange"]["space_id"] = json!("rel");
    ok(send(&mut s, 1, draft.clone()));
    let w = Req::WorkflowCreate {
        id: "prior".into(),
        space_id: "rel".into(),
        title: "t".into(),
        description: "d".into(),
        line: None,
        workspace: r.0.join("workspaces/w").display().to_string(),
    };
    assert!(matches!(call(&mut s, 1, w), Resp::Workflow(_)));
    ok(call(
        &mut s,
        0,
        Req::SpaceArchive {
            space_id: "rel".into(),
        },
    ));
    ok(call(&mut s, 0, release("q")));
    let verify = |s: &mut Service| {
        let spawns = s.runtime.spawned.lock().unwrap().len();
        assert!(
            matches!(call(s,4,Req::TicketList),Resp::Tickets(v) if v.iter().all(|t|t.id!="old"))
        );
        assert!(
            matches!(call(s,4,Req::WorkflowList),Resp::Workflows(v) if v.iter().all(|w|w.id!="prior"))
        );
        for uid in [4, 0] {
            reject(call(s, uid, Req::WorkflowGet { id: "prior".into() }));
        }
        reject(call(
            s,
            5,
            Req::TicketResolve {
                id: "old".into(),
                resolution: "new".into(),
            },
        ));
        reject(call(s, 5, escalate(&r, "old")));
        assert_eq!(spawns, s.runtime.spawned.lock().unwrap().len());
    };
    verify(&mut s);
    drop(s);
    let mut s = r.open();
    verify(&mut s);
    reject(send(&mut s, 4, draft));
    reject(send(
        &mut s,
        4,
        json!({"KnowledgeHistory":{"organization":"alpha","space_id":"rel","workflow_id":"prior"}}),
    ));
    let versions = send(
        &mut s,
        4,
        json!({"KnowledgeList":{"organization":"alpha","space_id":"rel"}}),
    );
    assert!(matches!(versions,Resp::KnowledgeVersions(v) if v.is_empty()));
}
#[test]
fn missing_mandatory_version_in_compacted_state_denies_before_executor() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "rule", 1, "block");
    let aid = create(&r, &mut s, "live");
    let other = create(&r, &mut s, "same-owner");
    let wal = factory_core::wal::FactoryWal::new(r.0.join("state.json"), 32);
    wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let mut snapshot = wal.load().unwrap();
    snapshot.knowledge.versions.clear();
    wal.compact(&snapshot).unwrap();
    let mut s = r.open();
    denied(&mut s, aid, "kb_read", "不可用");
    drop(s);
    snapshot.knowledge.mandatory.clear();
    wal.compact(&snapshot).unwrap();
    let mut s = r.open();
    denied(&mut s, aid, "kb_search", "不可用");
    assert!(fs::read_to_string(r.0.join("audit.jsonl"))
        .unwrap()
        .contains("rule_unavailable"));
    let before = s.snapshot();
    s.runtime.set_state(aid, abi::AgentState::Running);
    reject(call(&mut s, 1, retry()));
    assert_eq!(s.snapshot(), before);
    assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
    s.runtime.exit(aid, 0);
    reject(call(&mut s, 1, advance()));
    assert_eq!(s.snapshot().knowledge, before.knowledge);
    assert_eq!(s.snapshot().tool_grants, before.tool_grants);
    assert!(s.runtime.spawned.lock().unwrap().is_empty());
    assert_eq!(s.proxy.executor.0.load(Ordering::SeqCst), 0);
    // 同一 Owner 下只保留另一工单的历史引用，本单也不能重新派发或直接放行。
    let mut partial = snapshot;
    partial
        .knowledge
        .contexts
        .iter_mut()
        .find(|c| c.aid == other)
        .unwrap()
        .rules
        .clear();
    partial
        .knowledge
        .contexts
        .iter_mut()
        .find(|c| c.aid == other)
        .unwrap()
        .files = None;
    drop(s);
    wal.compact(&partial).unwrap();
    let mut s = r.open();
    denied(&mut s, other, "kb_read", "不可用");
    reject(call(
        &mut s,
        1,
        Req::WorkflowRetryStage {
            id: "same-owner".into(),
        },
    ));
    assert!(s.runtime.spawned.lock().unwrap().is_empty());
}
fn escalate(r: &Rig, id: &str) -> Req {
    Req::TicketEscalateToWorkflow {
        ticket_id: id.into(),
        workflow_id: "new".into(),
        workspace: r.0.join("workspaces/w").display().to_string(),
        line: None,
    }
}
#[test]
fn ticket_escalation_keeps_sibling_usage_private_and_audits_budget_denial() {
    let r = Rig::new();
    let mut s = r.open();
    let meter = gateway::usage::LocalGateway::start(
        &r.0,
        ["dept".into(), "p".into(), "q".into()].into(),
    ).unwrap();
    s.use_local_gateway(&meter);
    ok(call(&mut s, 0, Req::SpaceSetBudget { space_id: "dept".into(), token_budget: 123_456 }));
    meter.register(8, "q", 123_456).unwrap();
    meter.debit(8, 123_456).unwrap();
    meter.unregister(8).unwrap();
    let before = s.audits.len();
    let denied = call(&mut s, 3, escalate(&r, "open"));
    assert!(matches!(&denied, Resp::Err { code, message }
        if *code == abi::EPERM && message == "预算池无法担保本次派发"), "{denied:?}");
    let audit = s.audits[before..].last().unwrap();
    assert!(!audit.allowed && audit.actor == "ops" && audit.target == "ticket:open");
    assert!(!audit.reason.contains("123456") && !audit.reason.contains("dept"));
    assert!(s.runtime.spawned.lock().unwrap().is_empty());
    assert!(s.workflows.get("new").is_none());
    drop(meter);
    let before = s.audits.len();
    assert!(matches!(call(&mut s, 3, escalate(&r, "open")), Resp::Err { code: abi::EAGAIN, .. }));
    assert!(s.audits[before..].iter().any(|a| !a.allowed && a.target == "ticket:open"));
}

#[test]
fn resolved_ticket_rejected_before_spawn() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let old = s.snapshot();
    reject(call(&mut s, 3, escalate(&r, "case")));
    assert!(s.runtime.spawned.lock().unwrap().is_empty());
    assert_eq!(s.snapshot(), old);
    drop(s);
    let mut s = r.open();
    reject(call(&mut s, 1, Req::WorkflowGet { id: "new".into() }));
    assert!(matches!(
        call(&mut s, 3, escalate(&r, "open")),
        Resp::Ticket(_)
    ));
    assert_eq!(contexts(&mut s, "new")[0]["actor"], "ops");
    let before = s.tickets.clone();
    drop(s);
    let restored = r.open();
    assert_eq!(restored.tickets, before);
    assert_eq!(restored.workflows.get("new").unwrap().space_id, "p");
    assert!(matches!(restored.tickets.history("open").unwrap().events.last().unwrap().step,
        factory_core::tickets::TicketStep::Escalated { ref workflow_id } if workflow_id == "new"));
}
#[test]
fn ordinary_owned_proxy_checks_directory_owner_and_member_before_list_and_invoke() {
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "ordinary");
    let snapshot = s.snapshot();
    let ctx = snapshot.knowledge.task(aid).unwrap();
    assert!(ctx.owner.is_some() && ctx.files.is_none() && ctx.rules.is_empty() && !ctx.controlled);
    let list = |s: &mut Service| call(s, 0, Req::ToolProxy(ToolProxyRequest::ListTools { aid }));
    let path = r.0.join("members.toml");
    let data = fs::read_to_string(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let before = s.audits.len();
    assert!(matches!(list(&mut s), Resp::ToolProxy(ToolProxyResponse::Err { code: abi::EPERM, .. })));
    denied(&mut s, aid, "kb_read", "不可用");
    assert_eq!(s.audits.len(), before + 2);
    assert!(s.audits[before..].iter().all(|a| !a.allowed && a.actor == "dev" && a.target == "knowledge"
        && a.reason == "成员关系目录不可用"));
    fs::write(&path, &data).unwrap();
    assert!(matches!(list(&mut s), Resp::ToolProxy(ToolProxyResponse::Tools(t)) if !t.is_empty()));
    assert!(matches!(invoke(&mut s, aid, "kb_read"), ToolProxyResponse::Result { .. }));
    for replacement in [data.replace("principal=\"dev\"", "principal=\"former\""), data.replace("alpha", "beta")] {
        fs::write(&path, replacement).unwrap();
        assert!(matches!(list(&mut s), Resp::ToolProxy(ToolProxyResponse::Err { code: abi::EPERM, .. })));
        denied(&mut s, aid, "kb_read", "不可用");
    }
    assert_eq!(s.proxy.executor.0.load(Ordering::SeqCst), 1);
}

#[test]
fn proxy_recovers_memberships_and_honors_replacement_and_disable() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "rule", 1, "block");
    let aid = create(&r, &mut s, "live");
    let path = r.0.join("members.toml");
    let data = fs::read_to_string(&path).unwrap();
    fs::remove_file(&path).unwrap();
    denied(&mut s, aid, "kb_read", "不可用");
    fs::write(&path, &data).unwrap();
    assert!(matches!(invoke(&mut s, aid, "kb_read"), ToolProxyResponse::Result { .. }));
    drop(s);
    fs::remove_file(&path).unwrap();
    let mut s = r.open();
    denied(&mut s, aid, "kb_read", "不可用");
    fs::write(path, data.replace("policy_version=1", "policy_version=2")).unwrap();
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    denied(&mut s, aid, "kb_search", "R-1");
    publish(&mut s, "rule", 2, "other");
    assert!(matches!(
        invoke(&mut s, aid, "kb_search"),
        ToolProxyResponse::Result { .. }
    ));
    assert!(matches!(call(&mut s, 1, retry()), Resp::Workflow(_)));
    export(&s, aid);
    denied(&mut s, aid, "kb_read", "R-2");
    ok(send(&mut s, 3, change("rule", 2, json!("disable"))));
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    assert!(matches!(call(&mut s, 1, retry()), Resp::Workflow(_)));
    export(&s, 2);
    assert!(matches!(
        invoke(&mut s, 2, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    assert_eq!(contexts(&mut s, "live")[2]["rules"], json!([]));
}
#[test]
fn disable_retains_downgrade_baseline() {
    for (kind, first, second) in [("rule", "block", "other"), ("skill", "plan", "next")] {
        for once in [false, true] {
            let r = Rig::new();
            let mut s = r.open();
            for (uid, op) in [
                (1, edit(first, (kind == "skill").then_some("case"))),
                (1, json!("test")),
                (2, json!("approve")),
            ] {
                ok(send(&mut s, uid, change(kind, 1, op)));
            }
            if once {
                ok(send(&mut s, 3, change(kind, 1, json!("enable"))));
            }
            publish(&mut s, kind, 2, second);
            ok(send(&mut s, 3, change(kind, 2, json!("disable"))));
            drop(s);
            let mut s = r.open();
            reject(send(&mut s, 3, change(kind, 1, json!("enable"))));
            let result = send(&mut s, 3, change(kind, 1, json!("rollback")));
            if once {
                ok(result);
            } else {
                reject(result);
                ok(send(&mut s, 3, change(kind, 2, json!("enable"))));
            }
            let rows = list(&mut s);
            assert_eq!(rows[0]["active"], once);
            assert_eq!(rows[1]["active"], !once);
            if kind == "rule" {
                let aid = create(&r, &mut s, "live");
                denied(
                    &mut s,
                    aid,
                    if once { "kb_search" } else { "kb_read" },
                    if once { "R-1" } else { "R-2" },
                );
            }
        }
    }
}

fn oversized(r: &Rig) -> PathBuf {
    let path = r.0.join("workspaces/w/size");
    fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    path
}
fn advance() -> Req {
    Req::WorkflowAdvance {
        id: "live".into(),
        artifact: None,
    }
}
fn retry() -> Req {
    Req::WorkflowRetryStage { id: "live".into() }
}
#[test]
fn retry_checks_workspace_before_killing_or_revoking() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    s.runtime.set_state(aid, abi::AgentState::Running);
    let old = s.snapshot();
    oversized(&r);
    reject(call(&mut s, 1, retry()));
    assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
    assert_eq!(s.snapshot(), old);
}
#[test]
fn retry_checks_skill_count_before_killing() {
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "live");
    s.runtime.set_state(aid, abi::AgentState::Running);
    for n in 0..17 {
        for (uid, op) in [
            (1, edit("plan", Some("case"))),
            (1, json!("test")),
            (2, json!("approve")),
            (3, json!("enable")),
        ] {
            let mut c = change("skill", 1, op);
            c["KnowledgeChange"]["id"] = json!(format!("s{n}"));
            ok(send(&mut s, uid, c));
        }
    }
    let old = s.snapshot();
    reject(call(&mut s, 1, retry()));
    assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
    assert_eq!(s.snapshot(), old);
}
#[test]
fn advance_prepares_before_recording_artifact_and_gate_approval() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    s.runtime.exit(aid, 0);
    let req = Req::WorkflowAdvance {
        id: "live".into(),
        artifact: Some(factory_core::workflow::ArtifactRef {
            name: "doc".into(),
            path: "doc.md".into(),
            kind: "spec".into(),
        }),
    };
    let path = oversized(&r);
    reject(call(&mut s, 1, req.clone()));
    assert!(s.workflows.get("live").unwrap().artifacts.is_empty());
    assert!(s.proxy.grants.contains_key(&aid));
    fs::remove_file(path).unwrap();
    assert!(matches!(call(&mut s, 1, req), Resp::Workflow(_)));
    assert_eq!(s.workflows.get("live").unwrap().artifacts["pm"].len(), 1);
    assert!(s
        .runtime
        .spawned
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .args
        .last()
        .unwrap()
        .contains("doc.md"));
    s.runtime.exit(2, 0);
    assert!(matches!(call(&mut s, 1, advance()), Resp::Workflow(_)));
    let before = s.snapshot();
    let path = oversized(&r);
    let approve = Req::WorkflowApproveGate { id: "live".into() };
    reject(call(&mut s, 0, approve.clone()));
    assert_eq!(before, s.snapshot());
    fs::remove_file(path).unwrap();
    assert!(matches!(call(&mut s, 0, approve), Resp::Workflow(_)));
}
#[test]
fn advance_with_reused_aid_does_not_inherit_exit() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "rule", 1, "block");
    let aid = create(&r, &mut s, "live");
    drop(s);
    let mut s = r.open();
    s.runtime.exit(aid, 0);
    assert!(matches!(call(&mut s, 1, advance()), Resp::Workflow(_)));
    export(&s, aid);
    for restart in [false, true] {
        if restart {
            drop(s);
            s = r.open();
        }
        s.runtime.set_state(aid, abi::AgentState::Running);
        let rows = contexts(&mut s, "live");
        assert_eq!(rows[1]["aid"], aid);
        assert_ne!(rows[0]["dispatch_id"], rows[1]["dispatch_id"]);
        assert_eq!(s.workflows.get("live").unwrap().last_exit, None);
        reject(call(&mut s, 1, advance()));
        assert!(matches!(
            invoke(&mut s, aid, "kb_read"),
            ToolProxyResponse::Result { .. }
        ));
    }
}
#[test]
fn legacy_authorless_workflow_uses_operator_only_for_unmanaged_dispatch() {
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "live");
    s.wal.compact(&s.snapshot()).unwrap();
    drop(s);
    let path = r.0.join("state.json");
    let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    old.as_object_mut().unwrap().remove("knowledge").unwrap();
    old["workflows"]["items"]["live"]
        .as_object_mut()
        .unwrap()
        .remove("author")
        .unwrap();
    fs::write(path, serde_json::to_vec(&old).unwrap()).unwrap();
    let mut s = r.open();
    s.runtime.set_state(aid, abi::AgentState::Running);
    let resp = call(&mut s, 1, retry());
    assert!(matches!(resp, Resp::Workflow(_)), "{resp:?}");
    export(&s, aid);
    assert_eq!(contexts(&mut s, "live")[0]["actor"], "dev");
    assert_eq!(s.workflows.get("live").unwrap().author, "");
    assert!(matches!(
        invoke(&mut s, aid, "kb_read"),
        ToolProxyResponse::Result { .. }
    ));
    publish(&mut s, "rule", 1, "block");
    let old = s.snapshot();
    let killed = s.runtime.killed_trees.lock().unwrap().clone();
    reject(call(&mut s, 1, retry()));
    assert_eq!(s.snapshot(), old);
    assert_eq!(s.runtime.spawned.lock().unwrap().len(), 1);
    assert_eq!(*s.runtime.killed_trees.lock().unwrap(), killed);
    denied(&mut s, aid, "kb_read", "不可用");
}

#[test]
fn unknown_retry_keeps_live_grant_and_original_watcher() {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };
    for scenario in [
        RetryScenario::InfoUnavailable,
        RetryScenario::BothUnavailable,
    ] {
        let r = Rig::new();
        let mut s = r.open();
        publish(&mut s, "skill", 1, "plan");
        let aid = create(&r, &mut s, "live");
        drop(s);
        let service = Arc::new(Mutex::new(r.open_with(FinalWrite {
            scenario,
            inner: Default::default(),
            file: r.0.join("workspaces/w/demo.rs"),
        })));
        let mut s = service.lock().unwrap();
        s.runtime.inner.set_state(aid, abi::AgentState::Running);
        s.attach_watcher(&service);
        s.resume_watchers();
        let old = s.snapshot();
        let grants = s.proxy.grants.clone();
        let wal = fs::read(s.wal.wal_path()).unwrap();
        assert!(matches!(
            call(&mut s, 1, retry()),
            Resp::Err {
                code: abi::EAGAIN,
                ..
            }
        ));
        assert!(s.runtime.inner.killed_trees.lock().unwrap().is_empty());
        assert!(s.runtime.inner.spawned.lock().unwrap().is_empty());
        assert_eq!(s.proxy.grants, grants);
        assert_eq!(s.snapshot().knowledge.live, old.knowledge.live);
        assert_eq!(fs::read(s.wal.wal_path()).unwrap(), wal);
        let mut reopened = r.open();
        assert_eq!(reopened.proxy.grants, grants);
        assert_eq!(reopened.snapshot().knowledge.live, old.knowledge.live);
        assert!(matches!(
            invoke(&mut reopened, aid, "kb_read"),
            ToolProxyResponse::Result { .. }
        ));
        drop(reopened);
        s.runtime.inner.exit(aid, 9);
        drop(s);
        let limit = Instant::now() + Duration::from_secs(3);
        while service
            .lock()
            .unwrap()
            .workflows
            .get("live")
            .unwrap()
            .last_exit
            .is_none()
        {
            assert!(Instant::now() < limit, "原等待线程未回写");
            std::thread::park_timeout(Duration::from_millis(10));
        }
        drop(service);
        assert_eq!(
            r.open()
                .workflows
                .get("live")
                .unwrap()
                .last_exit
                .unwrap()
                .code,
            Some(9)
        );
    }
}
#[test]
fn oversized_second_manifest_preserves_observed_exit_across_restart() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let aid = create(&r, &mut s, "live");
    drop(s);
    let mut s = r.open_with(FinalWrite {
        scenario: RetryScenario::OversizedOnExit,
        inner: Default::default(),
        file: r.0.join("workspaces/w/demo.rs"),
    });
    s.runtime.inner.exit(aid, 17);
    let history = contexts(&mut s, "live");
    assert!(matches!(
        call(&mut s, 1, retry()),
        Resp::Err {
            code: abi::EPERM,
            ..
        }
    ));
    assert!(s.runtime.inner.spawned.lock().unwrap().is_empty());
    assert!(s.runtime.inner.killed_trees.lock().unwrap().is_empty());
    assert_eq!(contexts(&mut s, "live"), history);
    let exit = s
        .workflows
        .get("live")
        .unwrap()
        .last_exit
        .expect("二次清单失败必须保留真实退出记录");
    assert_eq!((exit.aid, exit.code), (aid, Some(17)));
    drop(s);
    let mut s = r.open();
    assert_eq!(s.workflows.get("live").unwrap().last_exit, Some(exit));
    assert_eq!(contexts(&mut s, "live"), history);
}

#[path = "common/controlled_kb.rs"]
mod controlled_kb;

#[test]
fn ticket_rejection_allows_disable_and_does_not_dispatch_skill_after_restart() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    assert!(matches!(
        call(
            &mut s,
            0,
            Req::TicketReject {
                id: "case".into(),
                reason: "still broken".into()
            }
        ),
        Resp::Ticket(_)
    ));
    let disable = change("skill", 1, json!("disable"));
    reject(send(&mut s, 1, disable.clone()));
    ok(send(&mut s, 3, disable.clone()));
    drop(s);
    let mut s = r.open();
    assert_eq!(list(&mut s)[0]["active"], false);
    ok(send(&mut s, 3, disable));
    reject(send(&mut s, 3, change("skill", 1, json!("enable"))));
    create(&r, &mut s, "no-skill");
    assert_eq!(contexts(&mut s, "no-skill")[0]["skills"], json!([]));
}

#[test]
fn ticket_rejection_blocks_use_even_before_disable() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    assert!(matches!(
        call(
            &mut s,
            0,
            Req::TicketReject {
                id: "case".into(),
                reason: "still broken".into()
            }
        ),
        Resp::Ticket(_)
    ));
    drop(s);
    let mut s = r.open();
    create(&r, &mut s, "no-skill");
    assert_eq!(contexts(&mut s, "no-skill")[0]["skills"], json!([]));
}

#[test]
fn ticket_recreated_space_cannot_register_from_old_case() {
    let r = Rig::new();
    let mut s = r.open();
    let space = s.spaces.get("p").unwrap().clone();
    ok(call(
        &mut s,
        0,
        Req::SpaceArchive {
            space_id: "p".into(),
        },
    ));
    ok(call(&mut s, 0, Req::SpaceCreate(space)));
    drop(s);
    let mut s = r.open();
    reject(send(
        &mut s,
        1,
        change("skill", 1, edit("plan", Some("case"))),
    ));
    assert_eq!(list(&mut s), json!([]));
}

#[test]
fn ticket_recreated_space_cannot_dispatch_skill_or_list_source_even_after_replay() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    let space = s.spaces.get("p").unwrap().clone();
    ok(call(
        &mut s,
        0,
        Req::SpaceArchive {
            space_id: "p".into(),
        },
    ));
    ok(call(&mut s, 0, Req::SpaceCreate(space)));
    drop(s);
    let mut s = r.open();
    assert_eq!(list(&mut s), json!([]));
    create(&r, &mut s, "no-archived-skill");
    assert_eq!(
        contexts(&mut s, "no-archived-skill")[0]["skills"],
        json!([])
    );
}
