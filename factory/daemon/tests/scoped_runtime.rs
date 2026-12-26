use std::{fs, io::ErrorKind, os::unix::net::UnixListener, process::Command};

#[test]
fn diagnostic_fails_closed_before_normal_startup() {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::path::PathBuf::from(format!("/tmp/f01-{}-{nonce:x}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let admin = UnixListener::bind(root.join("admin")).unwrap();
    admin.set_nonblocking(true).unwrap();
    fs::write(root.join("actors"), "invalid-actors-secret").unwrap();
    for args in [
        vec!["--check-scoped-runtime", "/run/missing"],
        vec!["--check-scoped-runtime", "/run/missing", "7"],
        vec!["--check-scoped-runtime", "/run/missing", "7", "bad/ref"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_factoryd"))
            .env_clear()
            .env("RONGOS_SOCK", root.join("admin"))
            .env("RONGOS_FACTORY_ACTORS", root.join("actors"))
            .env("RONGOS_FACTORY_SOCK", root.join("factory"))
            .env("RONGOS_FACTORY_STATE", root.join("state"))
            .env("RONGOS_MEMORY_ROOT", root.join("memory"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("diagnostic JSON");
        assert_eq!(report["activation"], "blocked");
        assert_eq!(report["query"], "failed");
        assert!(output.stderr.is_empty());
        assert_eq!(admin.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        for name in ["factory", "state", "memory"] {
            assert!(!root.join(name).exists());
        }
    }
    #[cfg(target_os = "linux")]
    for (op, aid, instance) in [
        ("info", "1", "bad/ref"),
        ("logs", "0", "target"),
        ("spawn", "1", "target"),
        ("kill_tree", "1", "target"),
        ("resume", "1", "target"),
        ("suspend", "1", "target"),
        ("wait", "1", "target"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_factoryd"))
            .env_clear()
            .args(["--check-scoped-runtime", "/run/missing", op, aid, instance])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let row: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(row["reason"], "invalid_arguments", "{op}");
    }
    fs::remove_dir_all(root).unwrap();
}
