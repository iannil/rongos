//! Real factoryctl + framed UDS + FactoryService. Only the actor directory and runtime are fixtures.
mod common;
#[path = "ide/review.rs"]
mod review;
use factory_core::{
    governance::ActorRole,
    runtime::MockRuntimeClient,
    space::{Space, SpaceKind},
};
use factoryd::{
    auth::ActorDirectory,
    cred::{peer_caller, UdsCaller},
    FactoryRequest as Req, FactoryResponse as Resp, FactoryService,
};
use serde_json::Value;
use std::{
    fs, os::unix::net::UnixListener, path::PathBuf, process::Command, thread, time::Duration,
};

type Service = FactoryService<MockRuntimeClient>;
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn caller(uid: u32) -> UdsCaller {
    UdsCaller {
        uid,
        gid: uid,
        pid: None,
    }
}
impl Fixture {
    fn new() -> Self {
        // Relative socket names fit sun_path even in deeply nested worktrees.
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = PathBuf::from(format!(
            "ide-test-{}-{}-{}",
            NEXT.fetch_add(1, Ordering::Relaxed),
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let mut text = "[[organization]]\nid='alpha'\ndepartments=['dept']\n".to_string();
        for (actor, space) in [("alice", "a"), ("carol", "a"), ("bob", "b"), ("erin", "a")] {
            text.push_str(&format!("[[membership]]\norganization='alpha'\nspace='proj-{space}'\nprincipal='{actor}'\npost='qa'\nnot_before=0\npolicy_version=1\n"));
        }
        fs::write(path.join("members.toml"), text).unwrap();
        Self(path)
    }
    fn open(&self) -> Service {
        let d = &self.0;
        let mut svc = Service::new(
            Default::default(),
            d.join("state"),
            d.join("tools"),
            d.join("shared"),
            d.join("workspaces"),
        )
        .unwrap()
        .with_memberships(&d.join("members.toml"))
        .unwrap();
        svc.actors = ActorDirectory::from_entries(vec![
            (1001, "alice".into(), ActorRole::Architect),
            (1002, "bob".into(), ActorRole::Architect),
            (1003, "carol".into(), ActorRole::Architect),
            (1005, "erin".into(), ActorRole::Developer),
        ])
        .unwrap();
        svc
    }
    fn seed(&self) -> Service {
        let mut svc = self.open();
        for (id, kind, parent) in [
            ("dept", SpaceKind::Department, None),
            ("proj-a", SpaceKind::Project, Some("dept")),
            ("proj-b", SpaceKind::Project, Some("dept")),
        ] {
            let reply = svc.handle_uds(
                UdsCaller::root(None),
                Req::SpaceCreate(Space {
                    id: id.into(),
                    name: id.into(),
                    kind,
                    parent_id: parent.map(String::from),
                    quota: abi::Quota::unspecified(),
                    shared_assets: vec![],
                    allowed_slots: vec![],
                }),
            );
            assert!(matches!(reply, Resp::Ok), "{reply:?}");
        }
        common::seed_build_chain(
            &mut |role, req| {
                svc.handle_uds(
                    caller(if role == common::Role::Author {
                        1001
                    } else {
                        1003
                    }),
                    req,
                )
            },
            "proj-a",
            "artifact",
            "ide",
        );
        svc
    }
    fn run(&self, svc: &mut Service, uid: u32, args: &[&str], ok: bool) -> Value {
        self.invoke(svc, Some(uid), args, ok)
    }
    fn invoke(&self, svc: &mut Service, uid: Option<u32>, args: &[&str], ok: bool) -> Value {
        let socket = self.0.join("factory.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let output = thread::scope(|scope| {
            let child = scope.spawn(|| {
                Command::new(env!("CARGO_BIN_EXE_factoryctl"))
                    .args(uid.map(|_| "--jsonl"))
                    .arg("ide")
                    .args(args)
                    .env("RONGOS_FACTORY_SOCK", &socket)
                    .output()
                    .unwrap()
            });
            while !child.is_finished() {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        let peer = peer_caller(&stream).unwrap();
                        assert_eq!(peer.uid, unsafe { libc::geteuid() });
                        let req = abi::read_msg::<Req>(&mut stream).unwrap();
                        // Simulate different OS accounts in one test process, never in client input.
                        let caller = uid.map_or(peer, |uid| UdsCaller { uid, ..peer });
                        let reply = svc.handle_uds(caller, req);
                        abi::write_msg(&mut stream, &reply).unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            child.join().unwrap()
        });
        fs::remove_file(socket).unwrap();
        assert_eq!(output.status.success(), ok, "{args:?} {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

#[test]
fn shared_work_and_review_are_read_from_the_service() {
    let f = Fixture::new();
    let mut svc = f.seed();
    let args = ["status", "alpha", "chg-ide"];
    let status = f.run(&mut svc, 1001, &args, true);
    let view = &status["IdeStatus"];
    assert_eq!(view["work"]["item_id"], "set-ide-0001");
    assert_eq!(view["context_version"], 1);
    assert_eq!(view["change_version"], 1);
    assert_eq!(view["source_commit"], "c0");
    assert_eq!(view["patch"], "diff --git a/x b/x");
    assert_eq!(view["diff"]["diff_id"], "diff-ide");
    assert_eq!(view["confirmation"]["by"], "carol");
    assert_eq!(status, f.run(&mut svc, 1003, &args, true));
    let denied = f.run(&mut svc, 1002, &args, false);
    assert_eq!(denied["Err"]["code"], abi::EPERM);
    assert!(!denied.to_string().contains("diff --git"));
}

#[test]
fn dispatch_submit_review_and_refresh_after_restart() {
    let f = Fixture::new();
    let mut svc = f.seed();
    let status = ["status", "alpha", "chg-ide"];
    let sent = f.run(&mut svc, 1001, &["dispatch", "alpha", "ctx-ide"], true);
    assert_eq!(sent["BuildContext"]["dispatches"][1]["source"], "ide");
    assert_eq!(sent["BuildContext"]["version"], 1);
    let submit = [
        "submit",
        "alpha",
        "chg-ide",
        "1",
        "1",
        "diff-ide",
        "diff-two",
        "$(touch never) 中文",
        "src/x",
    ];
    let denied = f.run(&mut svc, 1002, &submit, false);
    assert_eq!(denied["Err"]["code"], abi::EPERM);
    let result = f.run(&mut svc, 1001, &submit, true);
    assert_eq!(result["BuildDiff"]["summary"], "$(touch never) 中文");
    let mut late = submit;
    late[6] = "diff-race";
    let stale = f.run(&mut svc, 1001, &late, false);
    assert!(stale["Err"]["message"]
        .as_str()
        .unwrap()
        .contains("diff-two"));
    let pending = f.run(&mut svc, 1003, &status, true);
    assert_eq!(pending["IdeStatus"]["diff"]["diff_id"], "diff-two");
    assert!(pending["IdeStatus"]["confirmation"].is_null());
    let review = [
        "accept",
        "alpha",
        "chg-ide",
        "1",
        "diff-two",
        "review-two",
        "已核对原补丁",
    ];
    let denied = f.run(&mut svc, 1001, &review, false);
    assert!(denied["Err"]["message"].as_str().unwrap().contains("作者"));
    assert_eq!(
        f.run(&mut svc, 1005, &review, false)["Err"]["code"],
        abi::EPERM
    );
    f.run(&mut svc, 1003, &review, true);
    let accepted = f.run(&mut svc, 1001, &status, true);
    assert_eq!(
        accepted["IdeStatus"]["confirmation"]["decision"],
        "accepted"
    );
    assert_eq!(accepted["IdeStatus"]["confirmation"]["by"], "carol");
    drop(svc);
    let mut svc = f.open();
    assert_eq!(accepted, f.run(&mut svc, 1003, &status, true));
    let Resp::Audits(rows) = svc.handle_uds(caller(1001), Req::AuditList) else {
        panic!()
    };
    assert!(rows
        .iter()
        .any(|a| !a.allowed && a.target == "build-diff:alpha:diff-race"));
    let mut next = submit;
    next[5] = "diff-two";
    next[6] = "diff-three";
    f.run(&mut svc, 1001, &next, true);
    f.run(
        &mut svc,
        1003,
        &[
            "reject",
            "alpha",
            "chg-ide",
            "1",
            "diff-three",
            "review-three",
            "缺少测试",
        ],
        true,
    );
    let rejected = f.run(&mut svc, 1001, &status, true);
    assert_eq!(
        rejected["IdeStatus"]["confirmation"]["decision"],
        "rejected"
    );
    assert_eq!(rejected["IdeStatus"]["confirmation"]["reason"], "缺少测试");
}

#[test]
fn revising_preserves_original_patch_and_stale_versions_never_win() {
    let f = Fixture::new();
    let mut svc = f.seed();
    let patch = "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-old\n+new\n";
    let revise = [
        "revise", "alpha", "chg-ide", "1", "1", "diff-ide", "p1", "dg-p1", patch,
    ];
    let reply = f.run(&mut svc, 1001, &revise, true);
    assert_eq!(reply["BuildChange"]["version"], 2);
    assert_eq!(reply["BuildChange"]["patch"], patch);
    let mut race = revise;
    race[5] = "@";
    race[8] = "lost update";
    assert!(f.run(&mut svc, 1001, &race, false)["Err"]["message"]
        .as_str()
        .unwrap()
        .contains("过期"));
    let status = ["status", "alpha", "chg-ide"];
    let old = ["status", "alpha", "chg-ide", "diff-ide"];
    let historical = f.run(&mut svc, 1003, &old, true);
    let view = &historical["IdeStatus"];
    assert_eq!(view["patch"], "diff --git a/x b/x");
    assert_eq!(view["patch_version"], 1);
    assert_eq!(view["change_version"], 2);
    assert_eq!(view["diff"]["status"], "stale");
    assert_eq!(view["confirmation"]["status"], "invalidated");
    f.run(&mut svc, 1002, &old, false);
    f.run(
        &mut svc,
        1003,
        &["status", "alpha", "chg-ide", "unknown"],
        false,
    );
    let mut submit = [
        "submit",
        "alpha",
        "chg-ide",
        "1",
        "1",
        "@",
        "diff-next",
        "修订",
        "src/x",
    ];
    f.run(&mut svc, 1001, &submit, false);
    submit[4] = "2";
    f.run(&mut svc, 1001, &submit, true);
    let current = f.run(&mut svc, 1003, &status, true);
    assert_eq!(current["IdeStatus"]["patch"], patch);
    assert_eq!(current["IdeStatus"]["diff"]["change_version"], 2);
    assert!(matches!(
        svc.handle_uds(
            caller(1001),
            Req::BuildContextAdvance {
                organization: "alpha".into(),
                context_id: "ctx-ide".into(),
                context_version: 1,
                source_commit: "c1".into(),
                commit_digest: "dg-c1".into()
            }
        ),
        Resp::BuildContext(_)
    ));
    let late = f.run(
        &mut svc,
        1003,
        &[
            "accept",
            "alpha",
            "chg-ide",
            "1",
            "diff-next",
            "late",
            "old",
        ],
        false,
    );
    assert!(late["Err"]["message"]
        .as_str()
        .unwrap()
        .contains("版本落后"));
    submit[6] = "late-diff";
    f.run(&mut svc, 1001, &submit, false);
    submit[3] = "2";
    f.run(&mut svc, 1001, &submit, false);
    let refreshed = f.run(&mut svc, 1001, &status, true);
    assert_eq!(refreshed["IdeStatus"]["context_version"], 2);
    assert!(refreshed["IdeStatus"]["diff"].is_null());
    assert!(refreshed["IdeStatus"]["confirmation"].is_null());
}

#[test]
fn diff_submitter_cannot_become_their_own_independent_reviewer() {
    let f = Fixture::new();
    let mut svc = f.seed();
    // Carol is entitled to review Alice's patch. She must not replace its diff
    // with her own description and then sign it herself.
    let submit = [
        "submit",
        "alpha",
        "chg-ide",
        "1",
        "1",
        "diff-ide",
        "diff-peer",
        "自审",
        "src/x",
    ];
    f.run(&mut svc, 1003, &submit, false);
    let status = f.run(&mut svc, 1001, &["status", "alpha", "chg-ide"], true);
    assert_eq!(status["IdeStatus"]["current_diff_id"], "diff-ide");
}

#[test]
fn both_external_tool_templates_use_fixed_actions_and_one_data_argument() {
    let f = Fixture::new();
    let mut svc = f.seed();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ide");
    let vscode: Value =
        serde_json::from_slice(&fs::read(dir.join("vscode.tasks.json")).unwrap()).unwrap();
    let idea = fs::read_to_string(dir.join("idea.external-tools.xml")).unwrap();
    for action in ["status", "dispatch", "revise", "submit", "accept", "reject"] {
        let task = vscode["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["args"][1] == action)
            .unwrap();
        assert_eq!(task["type"], "process");
        assert_eq!(task["command"], "/usr/local/bin/factoryctl");
        assert_eq!(
            task["args"],
            serde_json::json!(["ide", action, "--fields", format!("${{input:{action}}}")])
        );
        assert!(vscode["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["id"] == action && v["type"] == "promptString"));
        assert!(idea.contains(&format!(
            "value=\"ide {action} --fields &quot;$Prompt$&quot;\""
        )));
    }
    let status = ["status", "--fields", "alpha|chg-ide"];
    let first = f.run(&mut svc, 1001, &status, true);
    assert_eq!(first["IdeStatus"]["current_diff_id"], "diff-ide");
    f.run(
        &mut svc,
        1001,
        &["dispatch", "--fields", "alpha|ctx-ide"],
        true,
    );
    f.run(
        &mut svc,
        1001,
        &[
            "revise",
            "--fields",
            r"alpha|chg-ide|1|1|diff-ide|p1|dg-p1|-old\n+new \| ok\n",
        ],
        true,
    );
    f.run(
        &mut svc,
        1001,
        &[
            "submit",
            "--fields",
            "alpha|chg-ide|1|2|@|diff-ui|summary with spaces|src/x",
        ],
        true,
    );
    let seen = f.run(&mut svc, 1003, &status, true);
    assert_eq!(seen["IdeStatus"]["patch"], "-old\n+new | ok\n");
    f.run(
        &mut svc,
        1003,
        &[
            "accept",
            "--fields",
            "alpha|chg-ide|1|diff-ui|review-ui|核对通过",
        ],
        true,
    );
    assert_eq!(
        f.run(&mut svc, 1001, &status, true),
        f.run(&mut svc, 1003, &status, true)
    );
    for args in [
        ["exec", "--fields", "anything"],
        ["status", "--fields", "alpha|chg-ide|diff-ui|extra"],
        ["revise", "--fields", r"bad\x"],
    ] {
        assert_eq!(f.run(&mut svc, 1001, &args, false)["Err"]["code"], 2);
    }
}

#[test]
fn real_peer_sees_escaped_patch_lines_until_membership_is_revoked() {
    let f = Fixture::new();
    let mut svc = f.seed();
    let patch = "-old\n+new\n+\u{1b}[31m";
    f.run(
        &mut svc,
        1001,
        &[
            "revise", "alpha", "chg-ide", "1", "1", "diff-ide", "p1", "dg-p1", patch,
        ],
        true,
    );
    let uid = unsafe { libc::geteuid() };
    let args = ["status", "--fields", "alpha|chg-ide"];
    // Production root always maps to Admin, irrespective of actor directory entries.
    if uid != 0 {
        svc.actors =
            ActorDirectory::from_entries(vec![(uid, "carol".into(), ActorRole::EndUser)]).unwrap();
        assert_eq!(
            f.invoke(&mut svc, None, &args, false)["Err"]["code"],
            abi::EPERM
        );
        svc.actors =
            ActorDirectory::from_entries(vec![(uid, "carol".into(), ActorRole::Architect)])
                .unwrap();
    }
    let view = f.invoke(&mut svc, None, &args, true);
    assert_eq!(view["IdeStatus"]["patch"], patch);
    assert_eq!(view["IdeStatus"]["patch_lines"][1], "+new");
    if uid != 0 {
        let members = f.0.join("members.toml");
        let rows = fs::read_to_string(&members).unwrap();
        fs::write(
            &members,
            rows.replace("principal='carol'", "principal='removed'"),
        )
        .unwrap();
        let denied = f.invoke(&mut svc, None, &args, false);
        assert_eq!(denied["Err"]["code"], abi::EPERM);
        assert!(!denied.to_string().contains("+new"));
    }
}
