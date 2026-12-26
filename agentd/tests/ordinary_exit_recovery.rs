//! Real processes: agentd's waitpid(-1) must never reap the gateway fixture.
mod common;
use gateway::usage::{ClientConfig, ServerConfig};
use serde_json::{json, Value};
use std::os::unix::{fs::PermissionsExt, net::UnixStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use std::{fs, path::Path, thread};

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}
fn until(timeout: u64, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(timeout);
    while !done() {
        assert!(Instant::now() < deadline, "condition timed out");
        thread::sleep(Duration::from_millis(25));
    }
}
fn start(mut cmd: Command, socket: &Path) -> Service {
    let mut service = Service(cmd.spawn().unwrap());
    until(5, || {
        assert!(service.0.try_wait().unwrap().is_none());
        UnixStream::connect(socket).is_ok()
    });
    service
}
fn read(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn request(socket: &Path, body: Value) -> Value {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    abi::write_msg(&mut stream, &body).unwrap();
    abi::read_msg(&mut stream).unwrap()
}

#[test]
fn offline_wait_and_expiry_survive_restart() {
    // Run inside the actual offline child on Linux, so the kernel supplies
    // its PID and UID to the same production gateway as any other worker.
    #[cfg(target_os = "linux")]
    if std::env::var(abi::ENV_AID).as_deref() == Ok("10") {
        let gw = std::path::PathBuf::from(abi::gateway_sock_path());
        let dir = gw.parent().unwrap();
        for phase in ["online", "adopted"] {
            until(12, || dir.join(phase).exists());
            for msg in [
                json!({"LlmCall":{"aid":10,"system":"","prompt":"x","max_tokens":1}}),
                json!({"LlmStream":{"aid":10,"request_id":1,"system":"","prompt":"x","max_tokens":1}}),
                json!({"Embedding":{"aid":10,"inputs":["x"],"max_tokens":1}}),
                json!({"Cancel":{"aid":10,"request_id":1}}),
                json!({"AgentExited":{"aid":10}}),
            ] {
                assert_eq!(request(&gw, msg)["Err"]["code"], abi::EPERM);
            }
            fs::write(dir.join(format!("{phase}.done")), "").unwrap();
        }
        thread::sleep(Duration::from_secs(20)); // parent terminates this adopted child
        return;
    }
    if let Some(path) = std::env::var_os("EXIT_TEST_LEDGER") {
        gateway::run(
            Path::new(&abi::gateway_sock_path()),
            Path::new("proc"),
            Path::new(&path),
            gateway::config::load_config(),
        )
        .unwrap();
        unreachable!();
    }
    let d = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "exit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    fs::create_dir(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    let ledger = d.join("ledger.json");
    let gw = d.join("gateway");
    let sock = d.join("agentd");
    let config = d.join("grant");
    let uid = unsafe { libc::geteuid() };
    let grant = ServerConfig {
        client: ClientConfig {
            socket: d.join("read"),
            gateway_uid: uid,
            reader_uid: uid + 1,
            scope: "test".into(),
            generation: 3,
            epoch: 7,
            period: "r1".into(),
            spaces: ["one".into()].into(),
            timeout_ms: 500,
            ttl_ms: 2000,
            max_frame: 8192,
        },
        expires_ms: u64::MAX,
        registrar_uid: uid,
        owners: [(1, "one".into()), (2, "one".into())].into(),
    };
    fs::write(&config, serde_json::to_vec(&grant).unwrap()).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    std::env::set_var("RONGOS_USAGE_CONFIG", &config);
    std::env::set_var("RONGOS_SOCK", &sock);
    gateway::usage::initialize(&ledger).unwrap();
    let gateway = |path: &Path| {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.env_clear()
            .current_dir(&d)
            .env("RONGOS_GATEWAY_SOCK", &gw)
            .env("RONGOS_USAGE_CONFIG", &config)
            .env("RONGOS_LLM_PID_FILE", d.join("pid"))
            .env("RONGOS_LLM_ENV_FILE", d.join("env"))
            .env("EXIT_TEST_LEDGER", path)
            .arg("--nocapture");
        start(cmd, &gw)
    };
    let start_agentd = |runtime: &str, logs: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentd"));
        cmd.env_clear()
            .env("RONGOS_GATEWAY_SOCK", &gw)
            .env("RONGOS_SOCK", &sock)
            .env("RONGOS_CGROUP", "off")
            .env("RONGOS_PROC_DIR", d.join("proc"))
            .env("RONGOS_RUNTIME_STATE", d.join(runtime));
        if logs {
            cmd.env("RONGOS_AGENT_LOG_DIR", d.join("logs"));
        }
        start(cmd, &sock)
    };
    let deep = std::env::var_os("RONGOS_TEST_EXIT_DEEP").is_some();
    let agentd = || start_agentd("runtime.json", deep);
    let g = gateway(&ledger);
    let a = agentd();
    let bundle = d.join("bundle");
    fs::create_dir(&bundle).unwrap();
    common::copy_shell_fixture(&bundle.join("sh"));
    fs::write(
        bundle.join("manifest.toml"),
        "name = 'exit-test'\nentry = 'sh'\n",
    )
    .unwrap();
    // Run the real checkpoint lifecycle only inside a dedicated, empty container.
    if deep {
        assert!(cfg!(target_os = "linux") && Path::new("/.dockerenv").exists());
        assert!(!Path::new(agentd::checkpoint::CHECKPOINT_ROOT).exists());
        let spec = abi::AgentSpec {
            bundle_path: bundle.to_string_lossy().into_owned(),
            args: vec![
                "-c".into(),
                "if [ -n \"$RONGOS_CHECKPOINT\" ]; then printf after; exit 21; fi; printf before; exec /bin/sleep 60".into(),
            ],
            labels: [("rongos.space".into(), "one".into())].into(),
            quota: abi::Quota {
                tokens: 50,
                ..abi::Quota::unspecified()
            },
            ..Default::default()
        };
        for aid in [1, 2] {
            assert_eq!(librongos::spawn(&spec).unwrap(), aid);
            until(3, || librongos::logs(aid, 0).is_ok_and(|s| s == "before"));
            assert_eq!(
                request(
                    &sock,
                    json!({"Checkpoint":{"aid":aid,"payload":[1],"suspend":true}})
                ),
                "Ok"
            );
        }
        assert_eq!(read(&ledger)["usage"]["seq"], 2);
        drop(a);
        fs::remove_file(d.join("runtime.json")).unwrap();
        let a = agentd();
        assert_eq!(
            librongos::info(1).unwrap().state,
            abi::AgentState::Suspended { deep: true }
        );
        assert_eq!(read(&ledger)["usage"]["seq"], 2);
        drop(g);
        librongos::kill_tree(1).unwrap();
        assert_eq!(librongos::wait(1).unwrap().code, None);
        assert!(matches!(
            librongos::resume(2),
            Err(librongos::AbiError::Again)
        ));
        let other = d.join("replacement.json");
        gateway::usage::initialize(&other).unwrap();
        let replacement = gateway(&other);
        for aid in [1, 2] {
            let r = request(
                &gw,
                json!({"Register":{"aid":aid,"parent":0,"declared":50,"labels":{"rongos.space":"one"},"exit_receipt":true}}),
            );
            assert_eq!(r["Registered"]["instance"], aid);
        }
        assert!(matches!(
            librongos::resume(2),
            Err(librongos::AbiError::Again)
        ));
        assert_eq!(
            librongos::info(2).unwrap().state,
            abi::AgentState::Suspended { deep: true }
        );
        assert_eq!(read(&other)["usage"]["seq"], 2);
        drop(replacement);
        let g = gateway(&ledger);
        until(4, || {
            read(&ledger)["usage"]["proofs"]["1"]["settled_seq"].is_number()
        });
        assert_eq!(read(&ledger)["accounts"]["2"]["remaining"], 50);
        librongos::resume(2).unwrap();
        assert_eq!(librongos::wait(2).unwrap().code, Some(21));
        assert_eq!(librongos::logs(2, 0).unwrap(), "beforeafter");
        until(4, || {
            read(&ledger)["usage"]["proofs"]["2"]["settled_seq"].is_number()
        });
        assert_eq!(read(&ledger)["usage"]["seq"], 4);
        drop(a);
        drop(g);
        fs::remove_dir_all(d).unwrap();
        return;
    }
    let gate = d.join("go");
    for aid in [1, 2] {
        let actual = librongos::spawn(&abi::AgentSpec {
            bundle_path: bundle.to_string_lossy().into_owned(),
            args: vec![
                "-c".into(),
                format!(
                    "while [ ! -f '{}' ]; do /bin/sleep 0.05; done; exit 17",
                    gate.display()
                ),
            ],
            labels: [("rongos.space".into(), "one".into())].into(),
            quota: abi::Quota {
                tokens: 50,
                ..abi::Quota::unspecified()
            },
            ..Default::default()
        })
        .unwrap();
        assert_eq!(actual, aid);
    }
    assert_eq!(read(&ledger)["usage"]["proofs"]["2"]["instance"], 2);
    drop(g);
    assert!(UnixStream::connect(&gw).is_err());
    let queue = d.join("runtime.exits");
    std::os::unix::fs::symlink(&d, &queue).unwrap();
    fs::write(gate, "").unwrap();
    assert!(matches!(
        librongos::wait(1),
        Err(librongos::AbiError::Io(_))
    ));
    fs::remove_file(&queue).unwrap();
    assert_eq!(librongos::wait(1).unwrap().code, Some(17));
    assert!(matches!(
        librongos::wait(1),
        Err(librongos::AbiError::NoSuchAgent)
    ));
    until(14, || {
        matches!(librongos::info(2), Err(librongos::AbiError::NoSuchAgent))
    });
    assert_eq!(read(&ledger)["usage"]["seq"], 2);
    drop(a);
    let records: Vec<_> = fs::read_dir(&queue)
        .unwrap()
        .map(|e| read(&e.unwrap().path()))
        .collect();
    assert_eq!(records.len(), 2);
    let receipt = records.iter().find(|r| r["aid"] == 1).unwrap();
    let g = gateway(&ledger);
    for (key, wrong) in [
        ("instance", json!(2)),
        ("epoch", json!(8)),
        ("period", json!("r2")),
        ("generation", json!(4)),
        ("aid", json!(2)),
        (
            "nonce",
            json!([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        ),
    ] {
        let mut bad = receipt.clone();
        bad[key] = wrong;
        assert!(
            request(&gw, json!({"AgentExitedBound":bad}))["Err"].is_object(),
            "{key}"
        );
        assert_eq!(read(&ledger)["usage"]["seq"], 2);
    }
    drop(g);
    // A newly provisioned ledger can reuse *all* the visible grant fields,
    // the same AID and even the same first registration sequence.
    let other = d.join("other.json");
    gateway::usage::initialize(&other).unwrap();
    let new_gateway = gateway(&other);
    let register = json!({"Register":{"aid":1,"parent":0,"declared":50,"labels":{"rongos.space":"one"},"exit_receipt":true}});
    let fresh = request(&gw, register.clone());
    assert_eq!(fresh["Registered"]["instance"], 1);
    assert_ne!(fresh["Registered"]["nonce"], receipt["nonce"]);
    assert!(request(&gw, register)["Err"].is_object());
    assert!(request(&gw, json!({"AgentExitedBound":receipt}))["Err"].is_object());
    assert_eq!(
        request(
            &gw,
            json!({"Register":{"aid":2,"parent":0,"declared":50,"labels":{"rongos.space":"one"}}})
        ),
        "Ok"
    );
    let a = agentd();
    // Give the worker time to receive actual Err replies before restoring the writer.
    thread::sleep(Duration::from_millis(550));
    assert_eq!(fs::read_dir(&queue).unwrap().count(), 2);
    assert_eq!(read(&other)["usage"]["seq"], 2);
    assert_eq!(read(&other)["accounts"]["1"]["remaining"], 50);
    drop(new_gateway);
    let g = gateway(&ledger);
    until(5, || {
        read(&ledger)["usage"]["proofs"]["1"]["settled_seq"].is_number()
    });
    until(5, || {
        read(&ledger)["usage"]["proofs"]["2"]["settled_seq"].is_number()
    });
    // The snapshot rename precedes receipt sync. Stop only after the last
    // durable acknowledgement, not in the middle of a writer transaction.
    until(5, || fs::read_dir(&queue).unwrap().next().is_none());
    let final_state = read(&ledger);
    assert_eq!(final_state["usage"]["seq"], 4);
    assert_eq!(final_state["accounts"], json!({}));
    drop(g);
    let g = gateway(&ledger);
    assert_eq!(request(&gw, json!({"AgentExitedBound":receipt})), "Ok");
    assert_eq!(request(&gw, json!({"AgentExited":{"aid":1}})), "Ok");
    until(3, || fs::read_dir(&queue).unwrap().next().is_none());
    assert_eq!(read(&ledger), final_state);

    // A definitive pre-fork rejection has no zombie/Wait to retry a failed
    // write. Retrying it must not collect any other registered live child.
    let mut grant = grant;
    grant.owners.extend([(3, "one".into()), (4, "one".into())]);
    fs::write(&config, serde_json::to_vec(&grant).unwrap()).unwrap();
    let release = d.join("release");
    let mut spec = abi::AgentSpec {
        bundle_path: bundle.to_string_lossy().into_owned(),
        args: vec!["-c".into(), format!(
            "i=0; while [ ! -f '{}' ] && [ $i -lt 400 ]; do i=$((i+1)); /bin/sleep 0.05; done; exit 23",
            release.display()
        )],
        labels: [("rongos.space".into(), "one".into())].into(),
        quota: abi::Quota {
            tokens: 50,
            ..abi::Quota::unspecified()
        },
        ..Default::default()
    };
    assert_eq!(librongos::spawn(&spec).unwrap(), 3);
    fs::remove_dir(&queue).unwrap();
    std::os::unix::fs::symlink(&d, &queue).unwrap();
    spec.args = vec!["bad\0argument".into()];
    assert!(matches!(
        librongos::spawn(&spec),
        Err(librongos::AbiError::Invalid)
    ));
    assert!(matches!(
        librongos::info(4),
        Err(librongos::AbiError::NoSuchAgent)
    ));
    assert_eq!(read(&ledger)["accounts"]["4"]["remaining"], 50);
    drop(g);
    fs::remove_file(&queue).unwrap();
    until(5, || {
        fs::read_dir(&queue).is_ok_and(|mut entries| {
            entries.any(|e| e.unwrap().path().extension().is_some_and(|x| x == "json"))
        })
    });
    let g = gateway(&ledger);
    until(5, || {
        read(&ledger)["usage"]["proofs"]["4"]["settled_seq"].is_number()
    });
    assert_eq!(read(&ledger)["usage"]["seq"], 7);
    assert_eq!(read(&ledger)["accounts"]["3"]["remaining"], 50);
    fs::write(release, "").unwrap();
    assert_eq!(librongos::wait(3).unwrap().code, Some(23));
    until(5, || fs::read_dir(&queue).unwrap().next().is_none());
    assert_eq!(read(&ledger)["usage"]["seq"], 8);
    let marker = d.join("forbidden");
    spec.args = vec!["-c".into(), format!("printf bad > '{}'", marker.display())];
    assert!(request(&gw, json!({"Register":{"aid":5,"parent":0,"declared":999,"labels":{"rongos.space":"old"},"exit_receipt":true}}))["Registered"].is_object());
    assert!(matches!(
        librongos::spawn(&spec),
        Err(librongos::AbiError::Again)
    ));
    assert!(!marker.exists());
    assert_eq!(read(&ledger)["accounts"]["5"]["remaining"], 999);
    spec.args = vec!["bad\0argument".into()];
    assert!(matches!(
        librongos::spawn(&spec),
        Err(librongos::AbiError::Invalid)
    ));
    until(4, || {
        read(&ledger)["usage"]["proofs"]["6"]["settled_seq"].is_number()
    });
    drop(a);
    fs::remove_file(d.join("runtime.json")).unwrap();
    let a = agentd();
    spec.args = vec!["-c".into(), "exit 19".into()];
    assert_eq!(librongos::spawn(&spec).unwrap(), 7);
    assert_eq!(librongos::wait(7).unwrap().code, Some(19));
    until(4, || fs::read_dir(&queue).unwrap().next().is_none());
    // Restoring a receipt is not exit evidence: a non-child disappearance
    // after adoption cannot authorize a refund, even after an explicit Kill.
    spec.args = vec!["-c".into(), "exec /bin/sleep 30".into()];
    assert_eq!(librongos::spawn(&spec).unwrap(), 8);
    drop(a);
    let a = agentd();
    assert_eq!(librongos::info(8).unwrap().state, abi::AgentState::Running);
    librongos::kill(8).unwrap();
    until(5, || {
        librongos::info(8).unwrap().state == abi::AgentState::Zombie
    });
    let adopted = librongos::wait(8).unwrap();
    assert_eq!((adopted.code, adopted.signal), (None, None));
    assert_eq!(read(&ledger)["accounts"]["8"]["remaining"], 50);
    assert!(fs::read_dir(&queue).unwrap().next().is_none());
    // Park a real same-number, different-owner gateway account. A task that
    // starts offline may not acquire it when the gateway comes back.
    assert!(request(&gw, json!({"Register":{"aid":10,"parent":0,"declared":999,"labels":{"rongos.space":"old"},"exit_receipt":true}}))["Registered"].is_object());
    drop(g);
    let mut required = spec.clone();
    required.require_metered_registration();
    assert!(matches!(
        librongos::spawn(&required),
        Err(librongos::AbiError::Again)
    ));
    #[cfg(target_os = "linux")]
    {
        spec.args = vec![
            "-c".into(),
            "exec \"$0\" --nocapture".into(),
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ];
    }
    let offline = librongos::spawn(&spec).expect("ordinary task should start without a gateway");
    assert_eq!(offline, 10);
    let info = librongos::info(offline).unwrap();
    assert_eq!(info.quota.tokens, 50);
    assert_eq!(info.labels, spec.labels);
    let pid = info.pid.unwrap();
    let g = gateway(&ledger);
    let check_degraded = |phase: &str| {
        if cfg!(target_os = "linux") {
            fs::write(d.join(phase), "").unwrap();
            until(5, || d.join(format!("{phase}.done")).exists());
        }
        let proc = d.join("proc");
        assert_eq!(gateway::cred::aid_for_pid(&proc, pid), Some(offline));
        assert!(
            !gateway::cred::aid_for_pid_retry(&proc, pid, offline),
            "offline process may not charge old account"
        );
        assert_eq!(read(&ledger)["accounts"]["10"]["remaining"], 999);
    };
    check_degraded("online");
    drop(a);
    let a = agentd();
    assert_eq!(librongos::info(offline).unwrap().pid, Some(pid));
    check_degraded("adopted");
    librongos::kill(offline).unwrap();
    until(5, || {
        librongos::info(offline).unwrap().state == abi::AgentState::Zombie
    });
    assert_eq!(librongos::wait(offline).unwrap().code, None);
    assert_eq!(read(&ledger)["accounts"]["10"]["remaining"], 999);
    required.args = vec!["-c".into(), "exit 9".into()];
    let strict = librongos::spawn(&required).unwrap();
    assert_eq!(
        read(&ledger)["accounts"][strict.to_string()]["remaining"],
        50
    );
    assert_eq!(librongos::wait(strict).unwrap().code, Some(9));
    until(5, || fs::read_dir(&queue).unwrap().next().is_none());
    drop(a);
    drop(g);
    // An unmetered installation can still run without a gateway, but even a
    // cold boot must not append previous instance output to a new preview.
    let a = start_agentd("legacy.json", true);
    spec.args = vec!["-c".into(), "printf old-final".into()];
    let old = librongos::spawn(&spec).unwrap();
    assert_eq!(librongos::wait(old).unwrap().code, Some(0));
    drop(a);
    fs::remove_file(d.join("legacy.json")).unwrap();
    let a = start_agentd("legacy.json", true);
    spec.args = vec!["-c".into(), "printf new-final".into()];
    let new = librongos::spawn(&spec).unwrap();
    assert!(new > old);
    assert_eq!(librongos::wait(new).unwrap().code, Some(0));
    assert_eq!(librongos::logs(new, 0).unwrap(), "new-final");
    drop(a);
    fs::remove_dir_all(d).unwrap();
}
