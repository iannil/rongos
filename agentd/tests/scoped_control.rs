//! A6 real two-service acceptance: two full stacks with different principal
//! UIDs on one disposable Linux guest, one task per stack created through the
//! delivered dedicated creation path, queries served over the dedicated
//! SOCK_SEQPACKET endpoints. The legacy management plane must stay blind to
//! all of it. Every scenario emits one sanitized JSONL row (`A6ROW ...`)
//! correlated to the durable audit trail; a missing item fails the guest.
//!
//! Online Spawn stays closed by design (A1–A6 delivery boundary): the
//! endpoint answers Spawn with EPERM and that boundary is itself asserted.
//! Task creation per stack goes through the trusted-launcher machinery the
//! earlier stages shipped (Probe/Manager bound to the real client process),
//! never through the legacy endpoint and never through mocks.

#[cfg(target_os = "linux")]
#[path = "common/scoped.rs"]
mod scoped;

use serde::Serialize;

/// The archiver (`tests/scenarios/scoped_runtime.sh`) rejects any run whose
/// row set is missing one of these exact scenarios.
pub const REQUIRED_CASES: [&str; 12] = [
    "own_a",
    "own_b",
    "foreign_a",
    "foreign_b",
    "ambiguous",
    "isolation",
    "pid_reuse",
    "restart",
    "revoke",
    "cleanup",
    "audit_failure",
    "retry",
];

/// One sanitized evidence row. `audit_id` correlates the scenario to the
/// durable audit trail or the trusted journal record it exercised.
#[derive(Serialize)]
struct Row<'a> {
    case: &'a str,
    revision: &'a str,
    principal: &'a str,
    instance_id: &'a str,
    expected: &'a str,
    observed: &'a str,
    audit_id: &'a str,
}

/// Host-safe contract pin: any platform can verify the evidence schema the
/// archiver will demand, without a guest.
#[test]
fn evidence_rows_carry_the_full_contract() {
    let mut unique = REQUIRED_CASES.to_vec();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 12, "scenario names must be unique");
    let row = Row {
        case: "own_a",
        revision: "4f4428847a16e140a2b08f4f1eaa3c5b0c58c5b1",
        principal: "alpha",
        instance_id: "not-created",
        expected: "spawned",
        observed: "spawned",
        audit_id: "alpha:1:own_a:spawn:allowed=true",
    };
    let value = serde_json::to_value(&row).unwrap();
    let fields = value.as_object().unwrap();
    assert_eq!(fields.len(), 7, "row schema is exactly the seven contract fields");
    for key in [
        "case",
        "revision",
        "principal",
        "instance_id",
        "expected",
        "observed",
        "audit_id",
    ] {
        assert!(fields.contains_key(key), "missing {key}");
        assert!(!fields[key].as_str().unwrap().is_empty(), "empty {key}");
    }
}

#[cfg(target_os = "linux")]
mod guest {
    use super::{scoped::*, REQUIRED_CASES, Row};
    use agentd::scoped::wire::{decode_response, encode_request, Limits, Request, Response, TaskRef, TaskState};
    use abi::sha256::sha256_hex;
    use serde_json::{json, Value};
    use std::{
        fs::{self, DirBuilder},
        io::{Read, Write},
        os::{
            fd::OwnedFd,
            unix::{
                fs::{DirBuilderExt, MetadataExt},
                net::UnixStream,
                process::CommandExt,
            },
        },
        path::{Path, PathBuf},
        process::{Child, Stdio},
        thread,
        time::{Duration, Instant},
    };

    const WAIT: Duration = Duration::from_secs(20);
    const TREE: &str = "/sys/fs/cgroup/scoped";

    struct Stack {
        principal: &'static str,
        uid: u32,
        gid: u32,
        worker_uid: u32,
        worker_gid: u32,
        root: &'static str,
        socket_dir: &'static str,
        socket: &'static str,
        admin: &'static str,
        run_ms: u64,
        audit_max: u64,
        retry: bool,
        control: Option<UnixStream>,
        client: Option<Child>,
        daemon: Option<Child>,
        owner: Option<Child>,
        task: Option<TaskRef>,
        worker: Option<u32>,
        journal: Option<PathBuf>,
    }

    impl Stack {
        fn config_path(&self) -> PathBuf {
            Path::new(self.root).join("config")
        }
        fn pin(&self) -> PathBuf {
            Path::new(self.root).join("authority")
        }
        fn records(&self) -> PathBuf {
            Path::new(self.root).join("records")
        }
        fn work(&self) -> PathBuf {
            Path::new(self.root).join("work")
        }
        fn state_file(&self) -> PathBuf {
            Path::new(self.root).join("state/state")
        }
    }

    fn a() -> Stack {
        Stack {
            principal: "alpha",
            uid: 1001,
            gid: 1002,
            worker_uid: 2001,
            worker_gid: 2002,
            root: "/root/a6/a",
            socket_dir: "/svc-a",
            socket: "/svc-a/alpha.sock",
            admin: "/root/a6/admin-a",
            run_ms: 600000,
            audit_max: 1048576,
            retry: true,
            control: None,
            client: None,
            daemon: None,
            owner: None,
            task: None,
            worker: None,
            journal: None,
        }
    }

    fn b() -> Stack {
        Stack {
            principal: "beta",
            uid: 1002,
            gid: 1003,
            worker_uid: 2002,
            worker_gid: 2003,
            root: "/root/a6/b",
            socket_dir: "/svc-b",
            socket: "/svc-b/beta.sock",
            admin: "/root/a6/admin-b",
            run_ms: 60000,
            audit_max: 16384,
            retry: false,
            control: None,
            client: None,
            daemon: None,
            owner: None,
            task: None,
            worker: None,
            journal: None,
        }
    }

    fn mkdir0700(path: &Path) {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn write_config(stack: &Stack) {
        let cfg = format!(
            "version = 1\nsocket_dir = \"{}\"\nstate_dir = \"{}/state\"\ntemplate_dir = \"{}/templates\"\nmax_connections = 4\nmax_per_principal = 1\nrequest_timeout_ms = 15000\naudit_max_bytes = {}\n",
            stack.socket_dir, stack.root, stack.root, stack.audit_max
        );
        fs::write(stack.config_path(), cfg).unwrap();
    }

    /// Provision and create through the trusted-launcher machinery, bound to
    /// the real client process. The owner child stays alive until the worker
    /// exits; the controller only needs the durable creation receipt.
    fn create(stack: &mut Stack, skip_aid: Option<abi::Aid>) {
        let create_out = Path::new(stack.root).join("create.bin");
        let retry_out = Path::new(stack.root).join("retry.bin");
        let mut env: Vec<(&str, String)> = vec![
            ("A6_CONFIG", stack.config_path().to_string_lossy().into()),
            ("A6_PIN", stack.pin().to_string_lossy().into()),
            ("A6_RECORDS", stack.records().to_string_lossy().into()),
            ("A6_WORK", stack.work().to_string_lossy().into()),
            ("A6_CREATE_OUT", create_out.to_string_lossy().into()),
            (
                "A6_SERVICE",
                stack.client.as_ref().unwrap().id().to_string(),
            ),
            ("A6_PRINCIPAL", stack.principal.into()),
            ("A6_UID", stack.uid.to_string()),
            ("A6_GID", stack.gid.to_string()),
            ("A6_RUN_MS", stack.run_ms.to_string()),
        ];
        if stack.retry {
            env.push(("A6_RETRY_OUT", retry_out.to_string_lossy().into()));
        }
        if let Some(skip) = skip_aid {
            // Scoped aid space is global across enrolled services; the second
            // launcher must not mint an aid another root already owns.
            env.push(("A6_AID_SKIP", skip.to_string()));
        }
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut child = guest_test_role("a6-owner", &env).spawn().unwrap();
        let deadline = Instant::now() + WAIT;
        while !create_out.try_exists().unwrap() {
            assert!(Instant::now() < deadline, "creation receipt never appeared");
            assert!(child.try_wait().unwrap().is_none(), "owner exited early");
            thread::sleep(Duration::from_millis(5));
        }
        // The daemon must never race a live launcher: the owner has to
        // finish every durable submit (including the retry replay) before
        // the controller starts restoring the records directory.
        let status = child.wait().unwrap();
        stack.owner = Some(child);
        assert!(status.success(), "owner did not finish cleanly");
        let bytes = fs::read(&create_out).unwrap();
        let Response::Spawned { task, .. } = decode_response(&bytes).unwrap() else {
            panic!("creation receipt is not a Spawned proof");
        };
        let journal = stack.records().join(&task.instance_id).join("journal/state");
        let saved: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        assert_eq!(saved["phase"], "Started");
        assert_eq!(saved["task"], serde_json::to_value(&task).unwrap());
        stack.task = Some(task);
        stack.worker = Some(saved["child"]["pid"].as_u64().unwrap() as u32);
        stack.journal = Some(journal);
    }

    fn start_daemon(stack: &mut Stack) {
        let mut cmd = role_command("daemon");
        cmd.env("RONGOS_SCOPED_CONFIG", stack.config_path());
        cmd.env("RONGOS_SCOPED_AUTHORITY_DIR", stack.pin());
        cmd.env("A6_ADMIN", stack.admin);
        let child = cmd.spawn().unwrap();
        stack.daemon = Some(child);
        wait_scoped_socket(stack.socket);
    }

    fn stop_daemon(stack: &mut Stack) {
        let child = stack.daemon.as_mut().unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
    }

    fn connect_client(stack: &mut Stack) {
        let (mut control, input) = UnixStream::pair().unwrap();
        control.set_read_timeout(Some(WAIT)).unwrap();
        let mut cmd = role_command("client");
        cmd.uid(stack.uid).gid(stack.gid);
        cmd.env("A6_SOCKET", stack.socket);
        cmd.env("A6_UID", stack.uid.to_string());
        cmd.env("A6_GID", stack.gid.to_string());
        cmd.env("A6_TIMEOUT_MS", "8000");
        cmd.stdin(Stdio::from(OwnedFd::from(input)));
        let client = cmd.spawn().unwrap();
        let mut ready = [0];
        control.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"R", "client readiness ping");
        let dir = Path::new("/sys/fs/cgroup").join(stack.principal);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("cgroup.procs"), client.id().to_string()).unwrap();
        stack.control = Some(control);
        stack.client = Some(client);
    }

    /// One request over the dedicated endpoint through the real client.
    /// The raw packet is returned for byte-exact denial comparisons.
    fn rpc_raw(stack: &Stack, request: &Request) -> Result<Vec<u8>, ()> {
        let control = stack.control.as_ref().unwrap();
        let mut writer = control.try_clone().unwrap();
        writer.write_all(&encode_request(request).unwrap()).unwrap();
        match receive(&mut writer) {
            Ok(packet) => Ok(packet),
            Err(_) => Err(()),
        }
    }

    fn rpc(stack: &Stack, request: &Request) -> Result<Response, ()> {
        rpc_raw(stack, request).map(|packet| decode_response(&packet).unwrap())
    }

    fn expect_eperm(stack: &Stack, request: &Request) -> Response {
        let response = rpc(stack, request).expect("endpoint must stay alive for this denial");
        assert!(
            matches!(response, Response::Error { code, .. } if code == abi::EPERM),
            "expected an identical EPERM denial, got {response:?}"
        );
        response
    }

    /// Correlate a UDS-driven scenario to its durable audit entry.
    fn audit_id(stack: &Stack, request_id: &str) -> String {
        let state: Value =
            serde_json::from_slice(&fs::read(stack.state_file()).unwrap()).unwrap();
        let audits = state["audit"].as_array().unwrap();
        let entry = audits
            .iter()
            .rev()
            .find(|a| a["request_id"].as_str() == Some(request_id))
            .unwrap_or_else(|| panic!("no durable audit entry for {request_id}"));
        format!(
            "{}:{}:{}:{}:allowed={}",
            entry["principal"].as_str().unwrap(),
            entry["epoch"],
            request_id,
            entry["action"].as_str().unwrap_or("spawn"),
            entry["allowed"]
        )
    }

    fn emit(
        revision: &str,
        case: &'static str,
        stack: &Stack,
        instance: &str,
        expected: &str,
        observed: &str,
        audit_id: &str,
    ) {
        assert_eq!(expected, observed, "scenario {case} diverged");
        let row = Row {
            case,
            revision,
            principal: stack.principal,
            instance_id: instance,
            expected,
            observed,
            audit_id,
        };
        println!("A6ROW {}", serde_json::to_string(&row).unwrap());
        EMITTED
            .lock()
            .unwrap()
            .push(case);
    }

    static EMITTED: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

    fn status_field(pid: u32, key: &str) -> String {
        let text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        text.lines()
            .find(|line| line.starts_with(key))
            .unwrap_or_else(|| panic!("/proc/{pid}/status has no {key}"))
            .to_owned()
    }

    fn ns_identity(pid: u32, name: &str) -> (u64, u64) {
        let m = fs::metadata(format!("/proc/{pid}/ns/{name}")).unwrap();
        (m.dev(), m.ino())
    }

    /// The kernel-side observer: credentials, supplementary groups, the
    /// seccomp/no-new-privs posture, the four unshared namespaces, and the
    /// exact delegated cgroup leaf for one worker. Returns the measured facts
    /// so the evidence row records what the kernel reported, not a label.
    fn observe_worker(stack: &Stack, pid: u32) -> String {
        let instance = stack.task.as_ref().unwrap().instance_id.clone();
        let uid_line = status_field(pid, "Uid:");
        let effective: u32 = uid_line.split_whitespace().nth(2).unwrap().parse().unwrap();
        assert_eq!(effective, stack.worker_uid, "worker effective uid");
        let gid_line = status_field(pid, "Gid:");
        let gid: u32 = gid_line.split_whitespace().nth(2).unwrap().parse().unwrap();
        assert_eq!(gid, stack.worker_gid, "worker effective gid");
        let groups = status_field(pid, "Groups:");
        let groups_n = groups.split_whitespace().count().saturating_sub(1);
        assert!(
            groups_n == 0,
            "worker must have no supplementary groups: {groups}"
        );
        let nnp = status_field(pid, "NoNewPrivs:")
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .to_owned();
        assert_eq!(nnp, "1");
        let seccomp = status_field(pid, "Seccomp:")
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .to_owned();
        assert_eq!(seccomp, "2");
        let mut unshared = 0u32;
        for name in ["net", "mnt", "uts", "ipc"] {
            if ns_identity(pid, name) != ns_identity(std::process::id(), name) {
                unshared += 1;
            }
        }
        assert_eq!(unshared, 4, "worker namespaces must all be unshared");
        let cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
        let expected_leaf = format!("0::/scoped/task-{instance}\n");
        assert_eq!(cgroup, expected_leaf, "worker cgroup leaf");
        assert!(Path::new(TREE).join(format!("task-{instance}")).is_dir());
        format!(
            "uid={effective}+gid={gid}+groups={groups_n}+nnp={nnp}+seccomp={seccomp}+ns={unshared}+cgroup=own"
        )
    }

    /// Durable revocation evidence: read the persisted grant entry and return
    /// its retired watermark; the caller checks it reached the epoch.
    fn revoked_through(stack: &Stack, principal: &str, epoch: u64) -> u64 {
        let state: Value =
            serde_json::from_slice(&fs::read(stack.state_file()).unwrap()).unwrap();
        let entry = state["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| {
                e["record"]["principal"].as_str() == Some(principal)
                    && e["record"]["epoch"].as_u64() == Some(epoch)
            })
            .unwrap_or_else(|| panic!("no durable grant entry for {principal} epoch {epoch}"));
        entry["revoked_through"]
            .as_u64()
            .expect("revoked_through is durable state")
    }

    /// Legacy endpoint handle for one stack's management plane.
    fn legacy(admin: &str, request: abi::Request) -> abi::Response {
        let mut stream = UnixStream::connect(admin).unwrap();
        stream.set_read_timeout(Some(WAIT)).unwrap();
        abi::write_msg(&mut stream, &request).unwrap();
        abi::read_msg(&mut stream).unwrap()
    }

    fn legacy_list_empty(admin: &str) {
        assert!(
            matches!(legacy(admin, abi::Request::List), abi::Response::List(tasks) if tasks.is_empty()),
            "scoped tasks must never surface on the legacy endpoint"
        );
    }

    #[test]
    #[ignore = "disposable A6 Linux guest only, requires private writable cgroup2"]
    fn two_service_isolation() {
        if let Ok(role) = std::env::var("A6_ROLE") {
            return dispatch(&role);
        }
        assert_eq!(
            std::env::var("RONGOS_TEST_SCOPED_GUEST").as_deref(),
            Ok("1"),
            "guest-only scenario"
        );
        assert!(fs::read_to_string("/proc/cmdline")
            .unwrap()
            .split_ascii_whitespace()
            .any(|s| s == "rongos.a42=1"));
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let revision =
            std::env::var("A6_REVISION").unwrap_or_else(|_| "unversioned".to_owned());
        fs::create_dir_all("/root/a6/proc").unwrap();
        DirBuilder::new().mode(0o755).create("/svc-a").unwrap();
        DirBuilder::new().mode(0o755).create("/svc-b").unwrap();

        // Bring up both stacks: real clients first, then one creation each
        // through the dedicated path, then the real daemons.
        let mut a = a();
        let mut b = b();
        let setup = |stack: &mut Stack, skip_aid: Option<abi::Aid>| {
            let root = Path::new(stack.root);
            mkdir0700(root);
            mkdir0700(&stack.pin());
            mkdir0700(&stack.records());
            mkdir0700(&stack.work());
            // The workspace must be a fresh directory owned by the future
            // worker before the launcher will pin it (check_workspace).
            let ws = stack.work().join("ws");
            DirBuilder::new().mode(0o700).create(&ws).unwrap();
            std::os::unix::fs::chown(&ws, Some(stack.worker_uid), Some(stack.worker_gid))
                .unwrap();
            mkdir0700(&root.join("state"));
            mkdir0700(&root.join("templates"));
            write_config(stack);
            connect_client(stack);
            create(stack, skip_aid);
            start_daemon(stack);
        };
        setup(&mut a, None);
        setup(&mut b, Some(a.task.as_ref().unwrap().aid));

        let (task_a, task_b) = (a.task.clone().unwrap(), b.task.clone().unwrap());
        let worker_a = a.worker.unwrap();
        let worker_b = b.worker.unwrap();
        assert_ne!(task_a, task_b);
        assert_ne!(worker_a, worker_b);

        // -- own_a / own_b ------------------------------------------------
        let limits = Limits {
            cpu_ms: 800,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 600000,
        };
        for (stack, task, tag) in [(&a, &task_a, "own_a"), (&b, &task_b, "own_b")] {
            let list = Request::List {
                version: 1,
                request_id: format!("{tag}-list"),
            };
            let Response::List { tasks, .. } = rpc(stack, &list).unwrap() else {
                panic!("list reply")
            };
            assert_eq!(tasks.len(), 1, "a service sees exactly its own task");
            assert_eq!(tasks[0].task, *task);
            assert_eq!(tasks[0].state, TaskState::Running);
            let info = Request::Info {
                version: 1,
                request_id: format!("{tag}-info"),
                aid: task.aid,
                instance_id: task.instance_id.clone(),
            };
            let Response::Info {
                state, template_id, limits: granted, ..
            } = rpc(stack, &info).unwrap() else {
                panic!("info reply")
            };
            assert_eq!(state, TaskState::Running);
            assert_eq!(template_id, "probe");
            assert_eq!(granted, limits, "the effective quota equals the approval");
            let logs = Request::Logs {
                version: 1,
                request_id: format!("{tag}-logs"),
                aid: task.aid,
                instance_id: task.instance_id.clone(),
                tail_lines: 8,
            };
            let Response::Logs { text, truncated, .. } = rpc(stack, &logs).unwrap() else {
                panic!("logs reply")
            };
            assert!(!truncated);
            assert!(text.contains(&task.instance_id), "log markers carry the instance");
            assert!(text.contains("marker="), "the worker printed its marker line");
            // Delivery boundary: online Spawn stays closed on the endpoint.
            let spawn = Request::Spawn {
                version: 1,
                request_id: format!("{tag}-spawn-denied"),
                template_id: "probe".into(),
                workspace_id: "ws".into(),
                run_ms: 100,
                limits: None,
            };
            let denied_spawn = expect_eperm(stack, &spawn);
            let observed = format!(
                "{}+{}+{}+{}+{}",
                if state == TaskState::Running {
                    "spawned"
                } else {
                    "unexpected"
                },
                if tasks.len() == 1 && tasks[0].task == *task {
                    "owned"
                } else {
                    "unexpected"
                },
                if template_id == "probe" && granted == limits {
                    "quota"
                } else {
                    "unexpected"
                },
                if !truncated && text.contains("marker=") && text.contains(&task.instance_id) {
                    "logs"
                } else {
                    "unexpected"
                },
                if matches!(denied_spawn, Response::Error { code, .. } if code == abi::EPERM) {
                    "spawn-closed"
                } else {
                    "unexpected"
                },
            );
            emit(
                &revision,
                tag,
                stack,
                &task.instance_id,
                "spawned+owned+quota+logs+spawn-closed",
                &observed,
                &audit_id(stack, &format!("{tag}-list")),
            );
        }

        // -- foreign_a / foreign_b / ambiguous ----------------------------
        for (stack, _own, foreign, tag) in [
            (&a, &task_a, &task_b, "foreign_a"),
            (&b, &task_b, &task_a, "foreign_b"),
        ] {
            let foreign_info = Request::Info {
                version: 1,
                request_id: format!("{tag}-info"),
                aid: foreign.aid,
                instance_id: foreign.instance_id.clone(),
            };
            let info_reply = expect_eperm(stack, &foreign_info);
            let foreign_logs = Request::Logs {
                version: 1,
                request_id: format!("{tag}-logs"),
                aid: foreign.aid,
                instance_id: foreign.instance_id.clone(),
                tail_lines: 1,
            };
            let logs_reply = expect_eperm(stack, &foreign_logs);
            let denied = |r: &Response| matches!(r, Response::Error { code, .. } if *code == abi::EPERM);
            let observed = if denied(&info_reply) && denied(&logs_reply) {
                "denied"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                tag,
                stack,
                &foreign.instance_id,
                "denied",
                observed,
                &audit_id(stack, &format!("{tag}-info")),
            );
        }
        {
            // Crossed references and unknown targets must be byte-identical
            // denials under one fixed request correlation.
            let mut denials = Vec::new();
            for (aid, instance) in [
                (task_b.aid, task_b.instance_id.clone()),
                (task_a.aid, "wrong".to_owned()),
                (4660, "0f0e0d0c0b0a09080706050403020100".to_owned()),
            ] {
                let request = Request::Info {
                    version: 1,
                    request_id: "a-ambiguous".into(),
                    aid,
                    instance_id: instance,
                };
                denials.push(rpc_raw(&a, &request).unwrap());
            }
            assert_eq!(denials[0], denials[1], "crossed and wrong-instance denials");
            assert_eq!(denials[1], denials[2], "wrong-instance and unknown denials");
            assert!(
                matches!(decode_response(&denials[0]).unwrap(), Response::Error { code, .. } if code == abi::EPERM)
            );
            let identical = denials.iter().all(|raw| *raw == denials[0]);
            let refused = denials.iter().all(|raw| {
                matches!(decode_response(raw), Ok(Response::Error { code, .. }) if code == abi::EPERM)
            });
            let observed = if identical && refused {
                "denied"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                "ambiguous",
                &a,
                &task_b.instance_id,
                "denied",
                observed,
                &audit_id(&a, "a-ambiguous"),
            );
        }

        // -- isolation -----------------------------------------------------
        {
            // Identity source missing: an unprovisioned daemon binds nothing.
            {
                let root = Path::new("/root/a6/c");
                mkdir0700(root);
                mkdir0700(&root.join("state"));
                mkdir0700(&root.join("templates"));
                mkdir0700(&root.join("authority"));
                DirBuilder::new().mode(0o755).create("/svc-c").unwrap();
                fs::write(
                    root.join("config"),
                    "version = 1\nsocket_dir = \"/svc-c\"\nstate_dir = \"/root/a6/c/state\"\ntemplate_dir = \"/root/a6/c/templates\"\nmax_connections = 4\nmax_per_principal = 1\nrequest_timeout_ms = 15000\naudit_max_bytes = 1048576\n",
                )
                .unwrap();
                let mut degraded = role_command("daemon")
                    .env("RONGOS_SCOPED_CONFIG", root.join("config"))
                    .env("RONGOS_SCOPED_AUTHORITY_DIR", root.join("authority"))
                    .env("A6_ADMIN", "/root/a6/admin-c")
                    .spawn()
                    .unwrap();
                thread::sleep(Duration::from_millis(1500));
                let binding = fs::read_dir("/svc-c").unwrap();
                assert!(
                    binding.count() == 0,
                    "a daemon with no published identity must not bind a socket"
                );
                assert!(Path::new("/root/a6/admin-c").exists());
                legacy_list_empty("/root/a6/admin-c");
                degraded.kill().unwrap();
                degraded.wait().unwrap();
                fs::remove_dir_all("/svc-c").unwrap();
            }
            // Unauthorized process: a real uid-1003 process that owns no grant
            // record is dropped from the dedicated endpoint without a reply.
            let outsider_dropped;
            let outsider_untouched;
            {
                let journal_before = fs::read(a.journal.as_ref().unwrap()).unwrap();
                let (mut control, input) = UnixStream::pair().unwrap();
                control.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let mut outsider = role_command("client");
                outsider.uid(1003).gid(1004);
                outsider
                    .env("A6_SOCKET", a.socket)
                    .env("A6_UID", "1003")
                    .env("A6_GID", "1004")
                    .env("A6_TIMEOUT_MS", "1500")
                    .stdin(Stdio::from(OwnedFd::from(input)));
                let mut outsider = outsider.spawn().unwrap();
                let mut ready = [0];
                control.read_exact(&mut ready).unwrap();
                let dir = Path::new("/sys/fs/cgroup/gamma");
                fs::create_dir(dir).unwrap();
                fs::write(dir.join("cgroup.procs"), outsider.id().to_string()).unwrap();
                let request = Request::Info {
                    version: 1,
                    request_id: "a-outsider".into(),
                    aid: task_a.aid,
                    instance_id: task_a.instance_id.clone(),
                };
                control
                    .write_all(&encode_request(&request).unwrap())
                    .unwrap();
                let mut verdict = [0];
                control.read_exact(&mut verdict).unwrap();
                outsider_dropped = &verdict == b"C";
                assert!(outsider_dropped, "the endpoint must drop an unauthorized process");
                outsider.wait().unwrap();
                outsider_untouched = journal_before == fs::read(a.journal.as_ref().unwrap()).unwrap();
                assert!(outsider_untouched, "the dropped process must not touch the journal");
            }
            // The legacy endpoint stays blind: empty lists, Wait refused, and
            // the scoped journal untouched by the refused wait.
            legacy_list_empty(a.admin);
            legacy_list_empty(b.admin);
            let journal_before = fs::read(a.journal.as_ref().unwrap()).unwrap();
            let refused = legacy(a.admin, abi::Request::Wait { aid: task_a.aid });
            let wait_refused =
                matches!(&refused, abi::Response::Err { code, .. } if *code == abi::ESRCH);
            assert!(
                wait_refused,
                "legacy Wait must never reap a scoped task: {refused:?}"
            );
            let wait_untouched = journal_before == fs::read(a.journal.as_ref().unwrap()).unwrap();
            assert!(wait_untouched);
            assert!(worker_alive(worker_a));
            // Both services still see exactly their own task.
            let mut own_visible = true;
            for (stack, task) in [(&a, &task_a), (&b, &task_b)] {
                let list = Request::List {
                    version: 1,
                    request_id: "isolation-list".into(),
                };
                let Response::List { tasks, .. } = rpc(stack, &list).unwrap() else {
                    panic!("list reply")
                };
                own_visible &= tasks.len() == 1 && tasks[0].task == *task;
                assert_eq!(tasks.len(), 1);
                assert_eq!(tasks[0].task, *task);
            }
            let expect_facts = |stack: &Stack| {
                format!(
                    "uid={}+gid={}+groups=0+nnp=1+seccomp=2+ns=4+cgroup=own",
                    stack.worker_uid, stack.worker_gid
                )
            };
            let observed = format!(
                "dropped={outsider_dropped}+untouched={outsider_untouched}+wait_refused={wait_refused}+wait_untouched={wait_untouched}+own={own_visible}+{};{}",
                observe_worker(&a, worker_a),
                observe_worker(&b, worker_b),
            );
            let expected = format!(
                "dropped=true+untouched=true+wait_refused=true+wait_untouched=true+own=true+{};{}",
                expect_facts(&a),
                expect_facts(&b),
            );
            let audit = format!(
                "journal={}",
                sha256_hex(&journal_before)[..16].to_owned()
            );
            emit(&revision, "isolation", &a, &task_a.instance_id, &expected, &observed, &audit);
        }

        // -- pid_reuse ------------------------------------------------------
        for (stack, tag) in [(&a, "a"), (&b, "b")] {
            let instance = stack.task.as_ref().unwrap().instance_id.clone();
            let journal = stack.journal.as_ref().unwrap().to_string_lossy().into_owned();
            let uid_env = stack.worker_uid.to_string();
            let gid_env = stack.worker_gid.to_string();
            let env = [
                ("A6_INSTANCE", instance.as_str()),
                ("A6_JOURNAL", journal.as_str()),
                ("A6_WORKER_UID", uid_env.as_str()),
                ("A6_WORKER_GID", gid_env.as_str()),
            ];
            let out = guest_test_role("a6-pidreuse", &env).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "pid reuse probe failed: {text}");
            let marker = text
                .lines()
                .find(|l| l.starts_with("A6-PIDREUSE-OK"))
                .unwrap()
                .to_owned();
            assert!(marker.contains(&instance));
            if tag == "a" {
                let observed = if marker.contains(&format!("instance={instance}"))
                    && marker.contains("start_ticks=")
                    && marker.contains("boot_id=")
                {
                    "pinned"
                } else {
                    "unexpected"
                };
                emit(
                    &revision,
                    "pid_reuse",
                    stack,
                    &instance,
                    "pinned",
                    observed,
                    &marker["A6-PIDREUSE-OK ".len()..],
                );
            }
        }

        // -- restart --------------------------------------------------------
        {
            let journal_before = fs::read(a.journal.as_ref().unwrap()).unwrap();
            // A killed daemon leaves its socket file behind; the restarted
            // daemon only becomes reachable once it rebinds a new inode.
            let old = fs::metadata(a.socket).unwrap();
            let (old_dev, old_ino) = (old.dev(), old.ino());
            stop_daemon(&mut a);
            assert!(worker_alive(worker_a), "a stopped daemon never owns its workers");
            // A crash leaves the exclusive endpoint behind on purpose: the
            // restarted daemon never unlinks an entry it did not retire. The
            // operator (this controller) removes the reviewed residue.
            fs::remove_file(a.socket).unwrap();
            start_daemon(&mut a);
            until(|| {
                let m = fs::metadata(a.socket).unwrap();
                (m.dev(), m.ino()) != (old_dev, old_ino)
            });
            let list = Request::List {
                version: 1,
                request_id: "a-restart-list".into(),
            };
            let Response::List { tasks, .. } = rpc(&a, &list).unwrap() else {
                panic!("list reply")
            };
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].task, task_a);
            assert_eq!(tasks[0].state, TaskState::Running);
            assert_eq!(journal_before, fs::read(a.journal.as_ref().unwrap()).unwrap());
            let a_restored = tasks.len() == 1
                && tasks[0].task == task_a
                && tasks[0].state == TaskState::Running
                && journal_before == fs::read(a.journal.as_ref().unwrap()).unwrap();
            // The other service never noticed anything.
            let list = Request::List {
                version: 1,
                request_id: "b-during-restart-list".into(),
            };
            let Response::List { tasks, .. } = rpc(&b, &list).unwrap() else {
                panic!("list reply")
            };
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].task, task_b);
            let b_undisturbed = tasks.len() == 1 && tasks[0].task == task_b;
            let observed = if a_restored && b_undisturbed {
                "restored"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                "restart",
                &a,
                &task_a.instance_id,
                "restored",
                observed,
                &audit_id(&a, "a-restart-list"),
            );
        }

        // -- revoke ---------------------------------------------------------
        {
            use agentd::scoped::{authority::Authority, config::Config};
            let cfg: Config =
                toml::from_str(&fs::read_to_string(a.config_path()).unwrap()).unwrap();
            // The live listener sweeps `authority.current()` on its own loop,
            // so the management writer can transiently hold the pin's lock.
            // Retry only a failed acquisition (WouldBlock); a revocation that
            // landed is never repeated.
            let deadline = Instant::now() + Duration::from_secs(10);
            let auth = loop {
                match Authority::open(&cfg, &a.pin()) {
                    Ok(mut opened) => match opened.revoke(a.principal, 1) {
                        Ok(()) => break opened,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(e) => panic!("revocation failed: {e}"),
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("authority open failed: {e}"),
                }
                assert!(Instant::now() < deadline, "authority busy for revocation");
                thread::sleep(Duration::from_millis(20));
            };
            let _ = auth;
            let watermark = revoked_through(&a, a.principal, 1);
            assert_eq!(
                watermark, 1,
                "the revocation watermark must be durable state, not a guess"
            );
            let b_watermark = revoked_through(&b, b.principal, 1);
            assert_eq!(b_watermark, 0, "revoking alpha never touches beta");
            until(|| !Path::new(a.socket).exists());
            let closed = rpc(
                &a,
                &Request::List {
                    version: 1,
                    request_id: "a-after-revoke".into(),
                },
            );
            assert!(closed.is_err(), "a revoked principal's endpoint must be gone");
            let list = Request::List {
                version: 1,
                request_id: "b-after-a-revoke".into(),
            };
            let Response::List { tasks, .. } = rpc(&b, &list).unwrap() else {
                panic!("list reply")
            };
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].task, task_b);
            legacy_list_empty(a.admin);
            let observed = if closed.is_err()
                && tasks.len() == 1
                && tasks[0].task == task_b
                && watermark == 1
                && b_watermark == 0
            {
                "retired"
            } else {
                "unexpected"
            };
            let audit = format!(
                "{}:{}:revoke:state:revoked_through={}",
                a.principal, 1, watermark
            );
            emit(
                &revision,
                "revoke",
                &a,
                &task_a.instance_id,
                "retired",
                observed,
                &audit,
            );
        }

        // -- cleanup --------------------------------------------------------
        {
            // B's launcher handed off at Started, so the daemon adopted the
            // task. When the worker exits naturally, the daemon's pinned
            // descriptor observes it: the empty leaf is reclaimed and the
            // record settles with the honest Observed cleanup — the daemon is
            // not the parent, so no waitpid status exists and none may be
            // fabricated — and only then does the owned view flip to Exited.
            let deadline = Instant::now() + Duration::from_secs(90);
            loop {
                let info = Request::Info {
                    version: 1,
                    request_id: "b-cleanup-info".into(),
                    aid: task_b.aid,
                    instance_id: task_b.instance_id.clone(),
                };
                let response = rpc(&b, &info).unwrap();
                let Response::Info { state, .. } = response else {
                    panic!("info reply")
                };
                if state == TaskState::Exited {
                    break;
                }
                assert!(Instant::now() < deadline, "worker b never exited");
                // A 2 s poll bounds the worst-case audit consumption at 45
                // entries (90 s deadline, ~8 KiB) plus ~3 KiB baseline, so B's
                // 16 KiB budget can never fence on a faster host; the
                // audit_failure fill then closes after ~40 short entries.
                thread::sleep(Duration::from_millis(2000));
            }
            let saved: Value =
                serde_json::from_slice(&fs::read(b.journal.as_ref().unwrap()).unwrap()).unwrap();
            assert_eq!(saved["phase"], "Exited");
            assert_eq!(
                saved["cleanup"]["kind"], "Observed",
                "the adopting daemon records the exit it watched, without a status"
            );
            assert!(
                saved["wait_status"].is_null(),
                "the daemon never fabricates a waitpid status"
            );
            // The reaper only removes the leaf once it is provably empty, so
            // its absence is the observable reclamation result.
            let leaf = Path::new(TREE).join(format!("task-{}", task_b.instance_id));
            until(|| !leaf.try_exists().unwrap());
            assert_eq!(
                saved["response"]["result"], "spawned",
                "the creation proof is preserved"
            );
            let logs = Request::Logs {
                version: 1,
                request_id: "b-cleanup-logs".into(),
                aid: task_b.aid,
                instance_id: task_b.instance_id.clone(),
                tail_lines: 4,
            };
            let Response::Logs { text, .. } = rpc(&b, &logs).unwrap() else {
                panic!("logs reply")
            };
            assert!(text.contains("marker="), "the exit record keeps the log");
            let list = Request::List {
                version: 1,
                request_id: "b-cleanup-list".into(),
            };
            let Response::List { tasks, .. } = rpc(&b, &list).unwrap() else {
                panic!("list reply")
            };
            assert_eq!(tasks.len(), 1, "the terminal record is still owned, not erased");
            let observed = if saved["phase"] == json!("Exited")
                && saved["cleanup"]["kind"] == json!("Observed")
                && saved["wait_status"].is_null()
                && saved["response"]["result"] == json!("spawned")
                && !leaf.try_exists().unwrap()
                && text.contains("marker=")
                && tasks.len() == 1
            {
                "reaped"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                "cleanup",
                &b,
                &task_b.instance_id,
                "reaped",
                observed,
                &audit_id(&b, "b-cleanup-info"),
            );
        }

        // -- audit_failure ---------------------------------------------------
        {
            let mut last_allowed = String::new();
            let mut denied = None;
            let mut denied_code = None;
            for i in 0..4096u32 {
                let id = format!("b-audit-{i}");
                let list = Request::List {
                    version: 1,
                    request_id: id.clone(),
                };
                match rpc(&b, &list) {
                    Ok(Response::List { .. }) => last_allowed = id,
                    Ok(Response::Error { code, .. }) => {
                        assert_eq!(
                            code, abi::EIO,
                            "audit exhaustion must fail closed, got code {code}"
                        );
                        denied = Some(id);
                        denied_code = Some(code);
                        break;
                    }
                    other => panic!("unexpected reply during audit fill: {other:?}"),
                }
            }
            let denied = denied.expect("the audit budget never failed closed");
            let state: Value =
                serde_json::from_slice(&fs::read(b.state_file()).unwrap()).unwrap();
            let audits = state["audit"].as_array().unwrap();
            let last = audits.last().unwrap();
            assert_eq!(
                last["allowed"], json!(true),
                "the last durable audit entry is the last allowed decision"
            );
            assert_eq!(last["request_id"], json!(last_allowed));
            let unaudited = audits.iter().all(|a| a["request_id"] != json!(denied));
            assert!(
                unaudited,
                "a failed audit write must not fabricate an entry"
            );
            let last_ok = last["allowed"] == json!(true) && last["request_id"] == json!(last_allowed);
            let observed = if denied_code == Some(abi::EIO) && unaudited && last_ok {
                "denied"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                "audit_failure",
                &b,
                &task_b.instance_id,
                "denied",
                observed,
                &format!(
                    "beta:1:{denied}:list:allowed=false last_allowed={last_allowed}"
                ),
            );
        }

        // -- retry ------------------------------------------------------------
        {
            let retry_out = Path::new(a.root).join("retry.bin");
            let mut owner = a.owner.take().unwrap();
            let status = owner.wait().unwrap();
            assert!(status.success(), "the owner replay exited cleanly");
            assert!(retry_out.try_exists().unwrap(), "the dedup replay never landed");
            let bytes = fs::read(&retry_out).unwrap();
            let Response::Spawned { task, .. } = decode_response(&bytes).unwrap() else {
                panic!("the replay receipt is not the original creation proof")
            };
            assert_eq!(task, task_a, "same request, same durable task");
            let instances = fs::read_dir(a.records())
                .unwrap()
                .filter(|entry| entry.as_ref().unwrap().path().is_dir())
                .count();
            assert_eq!(instances, 1, "a duplicate request creates no second instance");
            let log = fs::read_to_string(
                a.records()
                    .join(&task_a.instance_id)
                    .join("log"),
            )
            .unwrap();
            let markers = log.lines().filter(|l| l.starts_with("marker=")).count();
            assert_eq!(
                markers, 1,
                "one execution marker despite the duplicate request"
            );
            let state: Value =
                serde_json::from_slice(&fs::read(a.state_file()).unwrap()).unwrap();
            // Every submission attempt is durably audited — the original
            // creation and each replay attempt — and all of them were
            // admitted against the SAME durable task. One audited instance
            // across attempts is the deduplication fact; a count of one
            // decision would wrongly deny the audited replay attempt.
            let spawn_audits: Vec<&Value> = state["audit"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| {
                    entry["request_id"] == json!("same-request")
                        && entry["action"] == json!("spawn")
                })
                .collect();
            assert!(
                spawn_audits.len() >= 2,
                "the original creation and the replay attempt are both audited"
            );
            assert!(
                spawn_audits
                    .iter()
                    .all(|entry| entry["allowed"] == json!(true)),
                "every audited spawn attempt was admitted"
            );
            let audited_instances: std::collections::HashSet<_> = spawn_audits
                .iter()
                .filter_map(|entry| entry["instance"].as_str())
                .collect();
            assert_eq!(
                audited_instances.len(),
                1,
                "every audited attempt targets the same durable task"
            );
            assert_eq!(
                audited_instances.iter().next().copied(),
                Some(task_a.instance_id.as_str()),
                "the audited instance is the original task"
            );
            let observed = if task == task_a
                && instances == 1
                && markers == 1
                && spawn_audits.len() >= 2
                && spawn_audits
                    .iter()
                    .all(|entry| entry["allowed"] == json!(true))
                && audited_instances.len() == 1
            {
                "deduplicated"
            } else {
                "unexpected"
            };
            emit(
                &revision,
                "retry",
                &a,
                &task_a.instance_id,
                "deduplicated",
                observed,
                &audit_id(&a, "same-request"),
            );
        }

        // -- teardown ---------------------------------------------------------
        for stack in [&mut a, &mut b] {
            if stack.daemon.is_some() {
                stop_daemon(stack);
            }
            stack.control.take();
            if let Some(client) = stack.client.as_mut() {
                assert!(client.wait().unwrap().success(), "client exited cleanly");
            }
            if let Some(owner) = stack.owner.as_mut() {
                assert!(owner.wait().unwrap().success(), "owner exited cleanly");
            }
        }
        let mut emitted = EMITTED.lock().unwrap().clone();
        emitted.sort_unstable();
        let mut required = REQUIRED_CASES.to_vec();
        required.sort_unstable();
        assert_eq!(emitted, required, "every required scenario emitted exactly once");
        println!("A6-CONTROL-PASS cases={}", REQUIRED_CASES.len());
    }

    fn worker_alive(pid: u32) -> bool {
        fs::metadata(format!("/proc/{pid}")).is_ok()
    }

    fn dispatch(role: &str) {
        match role {
            "client" => {
                let socket = std::env::var("A6_SOCKET").unwrap();
                let uid: u32 = std::env::var("A6_UID").unwrap().parse().unwrap();
                let gid: u32 = std::env::var("A6_GID").unwrap().parse().unwrap();
                let timeout: u64 = std::env::var("A6_TIMEOUT_MS")
                    .unwrap_or_else(|_| "8000".into())
                    .parse()
                    .unwrap();
                client_relay(&socket, uid, gid, Duration::from_millis(timeout));
            }
            "daemon" => {
                assert_eq!(unsafe { libc::geteuid() }, 0);
                let admin = std::env::var("A6_ADMIN").unwrap();
                match agentd::serve(Path::new(&admin), Path::new("/root/a6/proc"), false) {
                    Ok(()) => std::process::exit(0),
                    Err(e) => {
                        eprintln!("agentd: scoped control daemon: {e}");
                        std::process::exit(1);
                    }
                }
            }
            other => panic!("unknown scoped-control role {other}"),
        }
    }
}
