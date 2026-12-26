//! Build factoryd in the same profile first. Run one scenario per disposable
//! offline Linux container, with a real, non-root cgroup path in /proc.
#![cfg(target_os = "linux")]

use agentd::scoped::{
    authority::Authority, config::Config, identity::GrantRecord, transport::capture_process,
    wire::Limits,
};
use std::{
    fs::{self, DirBuilder},
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Root(PathBuf);
impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn result(mut child: Process, success: bool) -> serde_json::Value {
    let until = Instant::now() + Duration::from_secs(6);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < until, "unbounded diagnostic");
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = std::io::read_to_string(child.0.stdout.take().unwrap()).unwrap();
    assert_eq!(status.success(), success, "{output}");
    let row: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert_eq!(row["activation"], "blocked");
    assert_eq!(row["query"], if success { "ok" } else { "failed" });
    row
}

#[test]
#[ignore = "requires a disposable Linux container and freshly built factoryd"]
fn factory_scoped() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    assert_eq!(unsafe { libc::geteuid() }, 0);
    for (action, allowed) in [("list", true), ("info", false), ("logs", false)] {
        check(action, allowed);
    }
}

fn check(action: &str, allowed: bool) {
    let path = PathBuf::from(format!("/run/f01-{}-{}", std::process::id(), now()));
    DirBuilder::new().mode(0o755).create(&path).unwrap();
    let root = Root(path);
    let dir = &root.0;
    for name in ["s", "private", "state", "templates", "pin"] {
        DirBuilder::new()
            .mode(if name == "s" { 0o755 } else { 0o700 })
            .create(dir.join(name))
            .unwrap();
    }
    let cfg = Config {
        version: 1,
        socket_dir: dir.join("s"),
        state_dir: dir.join("state"),
        template_dir: dir.join("templates"),
        max_connections: 3,
        max_per_principal: 2,
        request_timeout_ms: 1200,
        audit_max_bytes: 1048576,
    };
    fs::write(dir.join("config"), toml::to_string(&cfg).unwrap()).unwrap();
    let authority = Authority::provision(&cfg, &dir.join("pin"), 43000, &[]).unwrap();
    let factory = Path::new(env!("CARGO_BIN_EXE_agentd")).with_file_name("factoryd");
    let start = |socket_dir: &Path| {
        let mut cmd = Command::new(&factory);
        cmd.env_clear()
            .arg("--check-scoped-runtime")
            .arg(socket_dir);
        if action != "list" {
            cmd.args([action, "7", "other-owner"]);
        }
        Process(
            cmd.uid(43101)
                .gid(43102)
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    };
    let service = start(&cfg.socket_dir);
    let pid = service.0.id() as i32;
    if allowed {
        // Keep the authorized child alive while a second process with the same
        // UID, primary group and executable attempts to use the live endpoint.
        // SAFETY: the child remains owned and unreaped throughout the test.
        unsafe {
            assert_eq!(libc::kill(pid, libc::SIGSTOP), 0);
            let mut status = std::mem::zeroed::<libc::siginfo_t>();
            assert_eq!(
                libc::waitid(
                    libc::P_PID,
                    pid as u32,
                    &mut status,
                    libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT
                ),
                0
            );
            assert_eq!(status.si_code, libc::CLD_STOPPED);
        }
    }
    let instance = capture_process(service.0.id(), 43101, "f01-diagnostic").unwrap();
    let principal = "org.rongos.factory";
    let epoch = authority
        .issue(GrantRecord {
            principal: principal.into(),
            uid: 43101,
            epoch: 0,
            scope: "test".into(),
            expires_ms: now() + 15000,
            service_instance: instance,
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
    let _daemon = Process(
        Command::new(env!("CARGO_BIN_EXE_agentd"))
            .env_clear()
            .env("RONGOS_SOCK", dir.join("private/admin"))
            .env("RONGOS_PROC_DIR", dir.join("private/proc"))
            .env("RONGOS_RUNTIME_STATE", dir.join("private/runtime"))
            .env("RONGOS_GATEWAY_SOCK", dir.join("private/gateway"))
            .env("RONGOS_CGROUP", "off")
            .env("RONGOS_SCOPED_CONFIG", dir.join("config"))
            .env("RONGOS_SCOPED_AUTHORITY_DIR", dir.join("pin"))
            .spawn()
            .unwrap(),
    );
    if allowed {
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&cfg.socket_dir, &alias).unwrap();
        assert_eq!(
            result(start(&alias), false)["reason"],
            "endpoint_unavailable"
        );
        let other = result(start(&cfg.socket_dir), false);
        assert_eq!(other["reason"], "query_failed");
        // SAFETY: the original child is stopped and unreaped.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    }
    let row = result(service, allowed);
    assert_eq!(row["action"], action);
    if allowed {
        assert_eq!(row["tasks"], 0);
    } else {
        assert_eq!(row["reason"], "denied");
        assert!(!row.to_string().contains("other-owner"));
        assert!(row.get("text").is_none());
    }
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("state/state")).unwrap()).unwrap();
    let events = state["audit"].as_array().unwrap();
    assert_eq!(events.iter().filter(|e| e["action"] == action).count(), 1);
    assert!(events.iter().any(|event| {
        event["epoch"] == epoch
            && event["principal"] == principal
            && event["action"] == action
            && event["allowed"] == allowed
            && event["request_id"] == row["request_id"]
            && (allowed || event["instance"] == "other-owner")
    }));
    eprintln!(
        "factory_scoped: audit matched action={action} allowed={allowed} epoch={epoch} request={}",
        row["request_id"]
    );
    if allowed {
        result(start(&cfg.socket_dir), false); // A replacement cannot inherit the old grant.
    }
}
