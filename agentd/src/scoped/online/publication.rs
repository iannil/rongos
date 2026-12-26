//! Test-only synchronous publication barriers on the listener's own thread.
use super::*;
use crate::scoped::{identity::GrantRecord, transport::capture_process, wire::Limits};
use std::{
    cell::RefCell,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

const NAME: &str = "org.rongos.factory.sock";
thread_local! {
    static STAGES: RefCell<Option<Vec<(u32, Option<u32>)>>> = const { RefCell::new(None) };
}

pub(in crate::scoped) fn checkpoint(staged: &Path, mode: u32) {
    if !STAGES.with_borrow(Option::is_some) {
        return;
    }
    // Publication cannot advance while sampling the exact pathname used by
    // the client. Do not infer absence from an arbitrary I/O failure.
    assert_eq!(staged.symlink_metadata().unwrap().mode() & 0o7777, mode);
    let public = match staged.with_file_name(NAME).symlink_metadata() {
        Ok(m) => Some(m.mode() & 0o7777),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => panic!("public name: {e}"),
    };
    STAGES.with_borrow_mut(|stages| stages.as_mut().unwrap().push((mode, public)));
}

#[test]
#[ignore = "disposable Linux container with factoryd built in /build/debug"]
fn publish_only_after_listen_and_audit_once() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let root = PathBuf::from(format!("/run/publish-{}-{}", std::process::id(), now()));
    for name in ["", "s", "pin", "state", "templates"] {
        fs::DirBuilder::new()
            .mode(if matches!(name, "" | "s") {
                0o755
            } else {
                0o700
            })
            .create(root.join(name))
            .unwrap();
    }
    let cfg = Config {
        version: 1,
        socket_dir: root.join("s"),
        state_dir: root.join("state"),
        template_dir: root.join("templates"),
        max_connections: 2,
        max_per_principal: 1,
        request_timeout_ms: 1200,
        audit_max_bytes: 1048576,
    };
    let authority = Authority::provision(&cfg, &root.join("pin"), 43000, &[]).unwrap();
    let service = Command::new("/build/debug/factoryd")
        .env_clear()
        .arg("--check-scoped-runtime")
        .arg(&cfg.socket_dir)
        .uid(43101)
        .gid(43102)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let principal = "org.rongos.factory";
    let epoch = authority
        .issue(GrantRecord {
            principal: principal.into(),
            uid: 43101,
            epoch: 0,
            scope: "local".into(),
            expires_ms: now() + 10000,
            service_instance: capture_process(service.id(), 43101, "publish-check").unwrap(),
            actions: vec!["list".into()],
            template_ids: vec![],
            limits: Limits {
                cpu_ms: 50,
                mem_bytes: 67108864,
                pids_max: 1,
                wall_ms: 1000,
            },
        })
        .unwrap();
    STAGES.set(Some(Vec::new()));
    run(cfg, authority, ScopedView::default()).unwrap();
    let output = service.wait_with_output().unwrap();
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("state/state")).unwrap()).unwrap();
    fs::remove_dir_all(root).unwrap();
    assert_eq!(STAGES.take().unwrap(), vec![(0, None), (0o020, None)]);
    assert!(output.status.success(), "{output:?}");
    let row: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(row["query"], "ok");
    assert_eq!(row["activation"], "blocked");
    let audits: Vec<_> = state["audit"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["action"] == "list")
        .collect();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0]["request_id"], row["request_id"]);
    assert_eq!(audits[0]["principal"], principal);
    assert_eq!(audits[0]["epoch"], epoch);
    assert_eq!(audits[0]["allowed"], true);
}
