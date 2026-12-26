use gateway::usage::{Error, LocalGateway};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

// A concurrent child exit can interrupt recv on Linux. Only retry the wait,
// never the launch or RPC, and retain the original four-second deadline.
fn wait_ready(socket: &std::os::unix::net::UnixDatagram) {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut buf = [0; 128];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "gateway readiness timed out");
        socket.set_read_timeout(Some(left)).unwrap();
        match socket.recv(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("gateway readiness failed: {e}"),
            Ok(n) => return assert!(buf[..n].starts_with(b"READY=1")),
        }
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "gu{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn start(&self) -> LocalGateway {
        LocalGateway::start(&self.0, ["a".into(), "zero".into()].into()).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn scoped_live_and_final_counts_survive_disconnect_and_restart() {
    let dir = Dir::new();
    let server = dir.start();
    let client = server.client();
    let fetch = || {
        let sample = client.fetch().unwrap();
        let body: serde_json::Value = serde_json::from_str(&sample.body).unwrap();
        assert_eq!(body.as_object().unwrap().len(), 6);
        assert_eq!(body["space_tokens"]["zero"], 0);
        assert_eq!(body["space_tokens"].as_object().unwrap().len(), 2);
        assert!(!sample.accounts.contains_key(&9));
        assert!(body["used_by_aid"].get("9").is_none());
        (sample, body)
    };
    let (_, first) = fetch();
    assert_eq!(first["space_tokens"]["a"], 0);
    server.register(9, "private", 80).unwrap();
    server.debit(9, 30).unwrap();
    server.register(8, "a", 50).unwrap();
    let (live, registered) = fetch();
    let instance = live.accounts[&8].instance;
    assert_eq!(live.accounts[&8].limit, 50);
    assert_eq!(registered["used_by_aid"]["8"], 0);
    server.debit(8, 20).unwrap();
    let (sample, paid) = fetch();
    assert!(paid["seq"].as_u64() > registered["seq"].as_u64());
    assert_eq!(sample.accounts[&8].used, 20);
    assert_eq!(sample.accounts[&8].settled_seq, None);
    assert_eq!(paid["space_tokens"]["a"], 20);
    assert_eq!(paid["used_by_aid"]["8"], 20);
    drop(server);
    assert!(client.fetch().is_err());
    let server = dir.start();
    let (_, resumed) = fetch();
    assert_eq!(paid["seq"], resumed["seq"]);
    assert_eq!(paid["epoch"], resumed["epoch"]);
    server.unregister(8).unwrap();
    let (sample, closed) = fetch();
    assert_eq!(sample.accounts[&8].instance, instance);
    assert_eq!(sample.accounts[&8].settled_seq, closed["seq"].as_u64());
    assert_eq!(sample.accounts[&8].used, 20);
    assert_eq!(closed["space_tokens"]["a"], 20);
    assert!(closed["used_by_aid"].get("8").is_none());
    assert!(server.register(8, "a", 50).is_err());
}

#[test]
fn trust_is_not_negotiated_from_responses() {
    let dir = Dir::new();
    let server = dir.start();
    let client = server.client();
    for change in [
        |c: &mut gateway::usage::ClientConfig| c.gateway_uid ^= 1,
        |c: &mut gateway::usage::ClientConfig| c.reader_uid ^= 1,
        |c: &mut gateway::usage::ClientConfig| c.generation += 1,
        |c: &mut gateway::usage::ClientConfig| c.epoch += 1,
        |c: &mut gateway::usage::ClientConfig| c.period.push('x'),
        |c: &mut gateway::usage::ClientConfig| c.scope.push('x'),
        |c: &mut gateway::usage::ClientConfig| {
            c.spaces.insert("private".into());
        },
        |c: &mut gateway::usage::ClientConfig| c.max_frame = 0,
        |c: &mut gateway::usage::ClientConfig| c.ttl_ms = 0,
        |c: &mut gateway::usage::ClientConfig| c.timeout_ms = 0,
    ] {
        let mut bad = client.clone();
        change(&mut bad);
        assert!(bad.fetch().is_err());
    }
    assert!(client.fetch().is_ok());
    std::fs::write(client.socket.parent().unwrap().join("ledger.json"), b"{}").unwrap();
    assert!(matches!(client.fetch(), Err(Error::Unavailable)));
    drop(server);
    assert!(LocalGateway::start(&dir.0, client.spaces).is_err());
}

#[test]
fn managed_gateway_requires_explicit_genesis_and_trusted_registration() {
    use abi::{GatewayRequest, GatewayResponse};
    use gateway::usage::{ClientConfig, ServerConfig};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let dir = Dir::new();
    let d = dir.0.canonicalize().unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let uid = unsafe { libc::geteuid() };
    let config = d.join("grant");
    let managed = d.join("read");
    let gateway = d.join("g");
    let mut grant = ServerConfig {
        client: ClientConfig {
            socket: managed.clone(),
            gateway_uid: uid,
            reader_uid: uid,
            scope: "test".into(),
            generation: 1,
            epoch: 8,
            period: "2026".into(),
            spaces: ["a".into()].into(),
            timeout_ms: 200,
            ttl_ms: 2000,
            max_frame: 8192,
        },
        expires_ms: u64::MAX,
        registrar_uid: uid + 2,
        owners: [(8, "a".into())].into(),
    };
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateway"));
        cmd.env_clear()
            .env("RONGOS_USAGE_CONFIG", &config)
            .env("RONGOS_LEDGER_PATH", d.join("ledger.json"))
            .env("RONGOS_GATEWAY_SOCK", &gateway)
            .env("RONGOS_LLM_PID_FILE", d.join("pid"))
            .env("RONGOS_PROC_DIR", d.join("proc"))
            .env("RONGOS_LLM_ENV_FILE", d.join("env"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd
    };
    let init = || {
        let mut child = command().arg("--init-usage").spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status.success();
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                panic!("initialization opened the gateway instead of validating the grant");
            }
            std::thread::yield_now();
        }
    };
    let write = |g: &ServerConfig| std::fs::write(&config, serde_json::to_vec(g).unwrap()).unwrap();
    write(&grant);
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!init(), "production must not accept a same-uid grant");
    grant.client.reader_uid = uid + 1;
    grant.expires_ms = 1;
    write(&grant);
    assert!(!init(), "expired");
    grant.expires_ms = u64::MAX;
    write(&grant);
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!init(), "unprotected");
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(init());
    assert!(!init(), "never reset a ledger");
    let ready = std::os::unix::net::UnixDatagram::bind(d.join("ready")).unwrap();
    let mut child = command()
        .env("NOTIFY_SOCKET", d.join("ready"))
        .spawn()
        .unwrap();
    let check = std::panic::catch_unwind(|| {
        wait_ready(&ready);
        let mut wrong_reader = grant.client.clone();
        wrong_reader.reader_uid = uid;
        assert!(managed.exists());
        assert!(wrong_reader.fetch().is_err());
        let mut s = UnixStream::connect(&gateway).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        abi::write_msg(
            &mut s,
            &GatewayRequest::Register {
                aid: 8,
                parent: 0,
                declared: 50,
                labels: [("rongos.space".into(), "a".into())].into(),
            },
        )
        .unwrap();
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut s).unwrap(),
            GatewayResponse::Err {
                code: abi::EPERM,
                ..
            }
        ));
    });
    let _ = child.kill();
    let _ = child.wait();
    check.unwrap();
}

#[test]
fn failed_compaction_disables_publication_even_after_repair() {
    let dir = Dir::new();
    let server = dir.start();
    server.register(8, "a", 50).unwrap();
    let client = server.client();
    let tmp = client.socket.parent().unwrap().join("ledger.json.tmp");
    std::fs::create_dir(&tmp).unwrap();
    assert!(server.debit(8, 5).is_err());
    std::fs::remove_dir(&tmp).unwrap();
    assert!(client.fetch().is_err());
    drop(server);
    assert!(LocalGateway::start(&dir.0, client.spaces).is_err());
}

#[test]
fn malformed_frames_wrong_correlation_and_slow_readers_do_not_refresh_samples() {
    use std::io::Write;
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};
    use std::time::{Duration, Instant};
    let dir = Dir::new();
    let server = dir.start();
    server.register(8, "a", 50).unwrap();
    let mut c = server.client();
    let sample = c.fetch().unwrap();
    c.timeout_ms = 120;
    drop(server);
    let socket = UnixListener::bind(&c.socket).unwrap();
    std::fs::set_permissions(&c.socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    for attack in [
        "control",
        "oversized",
        "truncated",
        "wrong_nonce",
        "wrong_version",
        "spoofed_seq",
        "missing_proof",
        "array",
        "timeout",
    ] {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let (mut s,_) = socket.accept().unwrap();
                let req:serde_json::Value = abi::read_msg(&mut s).unwrap();
                let mut response = serde_json::json!({"version":1,"request_id":req["request_id"],"scope":c.scope,"period":c.period,"generation":c.generation,"sample":sample});
                let mut body:serde_json::Value = serde_json::from_str(&sample.body).unwrap();
                body["sampled_ms"]=(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64).into();
                response["sample"]["body"]=body.to_string().into();
                match attack {
                    "control" => {}
                    "oversized" => {s.write_all(&u32::MAX.to_le_bytes()).unwrap();return;}
                    "truncated" => {s.write_all(&[1,0,0,0]).unwrap();return;}
                    "wrong_nonce" => response["request_id"][0] = ((req["request_id"][0].as_u64().unwrap()+1)%256).into(),
                    "wrong_version" => response["version"] = 99.into(),
                    "spoofed_seq" => response["sample"]["accounts"]["8"]["settled_seq"] = 500.into(),
                    "missing_proof" => { response["sample"]["accounts"]["8"].as_object_mut().unwrap().remove("settled_seq"); }
                    "array" => response["sample"]["accounts"]["8"] = serde_json::json!(["a",1,50,0,0,null]),
                    "timeout" => {
                        let mut bytes = Vec::new();
                        abi::write_msg(&mut bytes,&response).unwrap();
                        for part in bytes.chunks(bytes.len()/4) {
                            if s.write_all(part).is_err() {break;}
                            std::thread::sleep(Duration::from_millis(65));
                        }
                        return;
                    }
                    _=>unreachable!()
                }
                abi::write_msg(&mut s,&response).unwrap();
            });
            let start = Instant::now();
            assert_eq!(
                c.fetch().is_ok(),
                attack == "control",
                "unexpected result for {attack}"
            );
            if attack == "timeout" {
                assert!(start.elapsed() < Duration::from_millis(230));
            }
        });
    }
}

#[cfg(target_os = "linux")]
#[test]
fn independent_reader_checks_live_auth_and_ledger() {
    use abi::{GatewayRequest, GatewayResponse};
    use gateway::usage::{ClientConfig, ServerConfig};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream, process::CommandExt};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    if let Ok(raw) = std::env::var("R1_READER_CLIENT") {
        assert_eq!(unsafe { libc::geteuid() }, 65534);
        let c: ClientConfig = serde_json::from_str(&raw).unwrap();
        c.validate_managed().unwrap();
        let sample = c.fetch();
        if std::env::var_os("R1_READER_DENY").is_some() {
            assert!(sample.is_err());
        } else {
            let sample = sample.unwrap();
            assert_eq!(sample.accounts.len(), 1);
            assert_eq!(sample.accounts[&8].space, "a");
            assert_eq!(sample.accounts[&8].limit, 50);
            let (used, pending) = match std::env::var("R1_EXPECTED").unwrap().as_str() {
                "registered" => (0, 0),
                "pending" => (0, 30),
                "paid" | "settled" => (20, 0),
                _ => panic!("unexpected disclosure"),
            };
            assert_eq!(
                (sample.accounts[&8].used, sample.accounts[&8].pending),
                (used, pending)
            );
            let body: serde_json::Value = serde_json::from_str(&sample.body).unwrap();
            assert_eq!(body["space_tokens"]["a"], used);
            if std::env::var("R1_EXPECTED").unwrap() == "settled" {
                assert!(body["used_by_aid"].get("8").is_none());
                assert_eq!(sample.accounts[&8].settled_seq, body["seq"].as_u64());
            } else {
                assert_eq!(body["used_by_aid"]["8"], used);
                assert_eq!(sample.accounts[&8].settled_seq, None);
            }
        }
        return;
    }
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let dir = Dir::new();
    let d = dir.0.canonicalize().unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let private = d.join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = private.join("grant");
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1/embeddings", upstream.local_addr().unwrap());
    let gateway = d.join("g");
    let c = ClientConfig {
        socket: d.join("usage"),
        gateway_uid: 0,
        reader_uid: 65534,
        scope: "read".into(),
        generation: 7,
        period: "r1".into(),
        epoch: 8,
        spaces: ["a".into()].into(),
        timeout_ms: 700,
        ttl_ms: 5000,
        max_frame: 8192,
    };
    let mut grant = ServerConfig {
        client: c.clone(),
        registrar_uid: 0,
        expires_ms: u64::MAX,
        owners: [(8, "a".into())].into(),
    };
    let write = |grant: &ServerConfig| {
        std::fs::write(&file, serde_json::to_vec(grant).unwrap()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(&grant);
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateway"));
        cmd.env_clear()
            .env("RONGOS_USAGE_CONFIG", &file)
            .env("RONGOS_EMBEDDING_UPSTREAM", &url)
            .env("RONGOS_LEDGER_PATH", private.join("ledger.json"))
            .env("RONGOS_GATEWAY_SOCK", &gateway)
            .env("RONGOS_LLM_PID_FILE", d.join("pid"))
            .env("RONGOS_PROC_DIR", d.join("proc"))
            .env("RONGOS_LLM_ENV_FILE", d.join("env"))
            .stdout(Stdio::null());
        cmd
    };
    assert!(command().arg("--init-usage").status().unwrap().success());
    let ready = std::os::unix::net::UnixDatagram::bind(d.join("ready")).unwrap();
    let mut child = command()
        .env("NOTIFY_SOCKET", d.join("ready"))
        .spawn()
        .unwrap();
    let check = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_ready(&ready);
        std::os::unix::fs::chown(&c.socket, None, Some(65534)).unwrap();
        let mut s = UnixStream::connect(&gateway).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        abi::write_msg(
            &mut s,
            &GatewayRequest::Register {
                aid: 8,
                parent: 0,
                declared: 50,
                labels: [("rongos.space".into(), "a".into())].into(),
            },
        )
        .unwrap();
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut s).unwrap(),
            GatewayResponse::Ok
        ));
        let read = |expected: &str| {
            let mut reader = Command::new(std::env::current_exe().unwrap());
            reader
                .args(["--exact", "independent_reader_checks_live_auth_and_ledger"])
                .gid(65534)
                .uid(65534)
                .env("R1_READER_CLIENT", serde_json::to_string(&c).unwrap());
            reader.env("R1_EXPECTED", expected);
            if expected == "deny" {
                reader.env("R1_READER_DENY", "1");
            }
            assert!(reader.status().unwrap().success());
        };
        read("registered");
        // Real gateway + kernel credentials + real HTTP transport. The upstream
        // response and local process export are controlled fixtures, not a cloud call.
        std::fs::create_dir(d.join("proc")).unwrap();
        std::fs::write(d.join("proc/8"), format!("pid={}\n", std::process::id())).unwrap();
        let mut agent = UnixStream::connect(&gateway).unwrap();
        agent
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        abi::write_msg(
            &mut agent,
            &GatewayRequest::Embedding {
                aid: 8,
                model: Some("test".into()),
                inputs: vec!["meter".into()],
                dimensions: Some(1),
                max_tokens: 30,
            },
        )
        .unwrap();
        let mut poll = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&upstream),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 3000) }, 1);
        let (mut http, _) = upstream.accept().unwrap();
        http.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        use std::io::{BufRead, Read, Write};
        let mut input = std::io::BufReader::new(&http);
        let mut len = 0;
        loop {
            let mut line = String::new();
            assert!(input.read_line(&mut line).unwrap() > 0);
            if line.trim().is_empty() {
                break;
            }
            if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = value.trim().parse().unwrap();
            }
        }
        input.read_exact(&mut vec![0; len]).unwrap();
        read("pending");
        let reply = r#"{"data":[{"embedding":[0.1]}],"usage":{"total_tokens":20}}"#;
        write!(http,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",reply.len(),reply).unwrap();
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut agent).unwrap(),
            GatewayResponse::EmbeddingResult {
                input_tokens: 20,
                ..
            }
        ));
        read("paid");
        std::fs::remove_file(d.join("proc/8")).unwrap();
        let mut registrar = UnixStream::connect(&gateway).unwrap();
        registrar
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        abi::write_msg(&mut registrar, &GatewayRequest::AgentExited { aid: 8 }).unwrap();
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut registrar).unwrap(),
            GatewayResponse::Ok
        ));
        read("settled");
        grant.owners.clear();
        write(&grant);
        read("deny");
        grant.owners.insert(8, "other".into());
        write(&grant);
        read("deny");
        grant.owners.insert(8, "a".into());
        grant.expires_ms = 1;
        write(&grant);
        read("deny");
        grant.expires_ms = u64::MAX;
        grant.client.generation += 1;
        write(&grant);
        read("deny");
        std::fs::remove_file(&file).unwrap();
        read("deny");
    }));
    let _ = child.kill();
    let _ = child.wait();
    check.unwrap();
}

#[test]
fn restarting_cannot_relabel_old_proofs_into_a_different_scope() {
    let dir = Dir::new();
    let server = dir.start();
    server.register(8, "private", 50).unwrap();
    server.debit(8, 20).unwrap();
    assert!(server.client().fetch().unwrap().accounts.is_empty());
    drop(server);
    assert!(LocalGateway::start(&dir.0, ["private".to_string()].into()).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn production_unknown_http_survives_exit_until_exclusive_operator_reconciliation() {
    use abi::{GatewayRequest, GatewayResponse};
    use gateway::usage::{ClientConfig, ServerConfig};
    use std::io::{BufRead, Read, Write};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};
    use std::process::{Command, Stdio};
    use std::time::Duration;
    let dir = Dir::new();
    let d = dir.0.canonicalize().unwrap();
    let path = d.join("ledger.json");
    let general = d.join("g");
    let config = d.join("grant");
    let uid = unsafe { libc::geteuid() };
    let grant = ServerConfig {
        client: ClientConfig {
            gateway_uid: uid,
            reader_uid: uid + 1,
            scope: "test".into(),
            generation: 1,
            period: "2026-12".into(),
            epoch: 77,
            spaces: ["a".into()].into(),
            socket: d.join("u"),
            timeout_ms: 500,
            ttl_ms: 5000,
            max_frame: 8192,
        },
        registrar_uid: uid,
        expires_ms: u64::MAX,
        owners: [(8, "a".into())].into(),
    };
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(&config, serde_json::to_vec(&grant).unwrap()).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let command = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_gateway"));
        cmd.env_clear()
            .env("RONGOS_USAGE_CONFIG", &config)
            .env("RONGOS_GATEWAY_SOCK", &general)
            .env("RONGOS_LEDGER_PATH", &path)
            .env("RONGOS_PROC_DIR", d.join("proc"))
            .env("RONGOS_LLM_ENV_FILE", d.join("env"))
            .env("RONGOS_LLM_PID_FILE", d.join("pid"))
            .env("RONGOS_LLM_ROUTE", "local-only")
            .env(
                "RONGOS_LLM_LOCAL_UPSTREAM",
                format!(
                    "http://{}/v1/chat/completions",
                    listener.local_addr().unwrap()
                ),
            )
            .stdout(Stdio::null());
        cmd
    };
    assert!(command().arg("--init-usage").status().unwrap().success());
    let ready = std::os::unix::net::UnixDatagram::bind(d.join("ready")).unwrap();
    let mut child = command()
        .env("NOTIFY_SOCKET", d.join("ready"))
        .spawn()
        .unwrap();
    let resolve = |epoch: &str, instance: &str, total: &str| {
        command()
            .args([
                "--resolve-usage",
                "2026-12",
                epoch,
                "8",
                instance,
                "1",
                total,
            ])
            .status()
            .unwrap()
            .success()
    };
    let send = |req| {
        let mut s = UnixStream::connect(&general).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        abi::write_msg(&mut s, &req).unwrap();
        s
    };
    let check = std::panic::catch_unwind(|| {
        wait_ready(&ready);
        let mut reg = send(GatewayRequest::Register {
            aid: 8,
            parent: 0,
            declared: 50,
            labels: [("rongos.space".into(), "a".into())].into(),
        });
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut reg).unwrap(),
            GatewayResponse::Ok
        ));
        std::fs::create_dir(d.join("proc")).unwrap();
        std::fs::write(d.join("proc/8"), format!("pid={}\n", std::process::id())).unwrap();
        let mut agent = send(GatewayRequest::LlmCall {
            aid: 8,
            system: String::new(),
            prompt: "x".into(),
            messages: vec![],
            model: None,
            max_tokens: 30,
            tools: vec![],
        });
        let mut poll = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&listener),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 3000) }, 1);
        let (mut http, _) = listener.accept().unwrap();
        http.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut input = std::io::BufReader::new(&http);
        let mut len = 0;
        loop {
            let mut line = String::new();
            assert!(input.read_line(&mut line).unwrap() > 0);
            if line.trim().is_empty() {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = n.trim().parse().unwrap();
            }
        }
        input.read_exact(&mut vec![0; len]).unwrap();
        let reply = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
        write!(http,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",reply.len(),reply).unwrap();
        assert!(
            matches!(abi::read_msg::<GatewayResponse>(&mut agent).unwrap(),GatewayResponse::Err{message,..} if message.contains("已登记对账 #1"))
        );
        std::fs::remove_file(d.join("proc/8")).unwrap();
        let mut exit = send(GatewayRequest::AgentExited { aid: 8 });
        assert!(matches!(
            abi::read_msg::<GatewayResponse>(&mut exit).unwrap(),
            GatewayResponse::Ok
        ));
        assert!(!resolve("77", "1", "20"));
        let l = gateway::ledger::load(&path);
        assert_eq!(l.available(8), Some(Some(20)));
        assert_eq!(l.reconciliations.len(), 1);
    });
    let _ = child.kill();
    let _ = child.wait();
    check.unwrap();
    assert!(!resolve("78", "1", "20"));
    assert!(!resolve("77", "2", "20"));
    assert!(resolve("77", "1", "20"));
    let posted = std::fs::read(&path).unwrap();
    assert!(resolve("77", "1", "20"));
    assert!(!resolve("77", "1", "21"));
    assert_eq!(posted, std::fs::read(&path).unwrap());
    let l = gateway::ledger::load(&path);
    assert_eq!(l.space_used_tokens("a"), 20);
    assert_eq!(l.balance(8), None);
    assert!(l.reconciliations.is_empty());
}
