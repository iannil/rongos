use super::*;
use abi::sha256::sha256_hex;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command},
    sync::{Arc, Mutex},
    time::Duration,
};

fn address() -> String {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}
#[test]
fn portal_knowledge_auth_scope_and_review() {
    let r = Rig::new();
    let mut s = r.open();
    create(&r, &mut s, "demo");
    s.tokens = factoryd::auth::TokenStore::from_entries(
        [
            ("dev", ActorRole::Developer),
            ("peer", ActorRole::Architect),
            ("ops", ActorRole::OpsEngineer),
            ("outsider", ActorRole::Architect),
        ]
        .into_iter()
        .map(|(a, role)| (sha256_hex(a.as_bytes()), a.to_string(), role))
        .collect(),
    )
    .unwrap();
    let addr = address();
    factoryd::http::spawn_portal_server(addr.clone(), Arc::new(Mutex::new(s))).unwrap();
    let post = |actor: &str, path: &str, body: Value, status: u16| {
        let mut sock = TcpStream::connect(&addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let auth = if actor.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {actor}\r\n")
        };
        write!(sock,"POST /api/v1/knowledge/{path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.to_string().len()).unwrap();
        let mut text = String::new();
        sock.read_to_string(&mut text).unwrap();
        assert!(text.starts_with(&format!("HTTP/1.1 {status} ")), "{text}");
        assert!(!text.contains("TOPSECRET"));
        serde_json::from_str::<Value>(text.split_once("\r\n\r\n").unwrap().1).unwrap()
    };
    let scope = json!({"organization":"alpha","space_id":"p"});
    let history = json!({"organization":"alpha","space_id":"p","workflow_id":"demo"});
    for (path, input) in [
        ("list", scope.clone()),
        ("history", history.clone()),
        (
            "change",
            change("skill", 1, edit("plan", Some("case")))["KnowledgeChange"].clone(),
        ),
    ] {
        post("", path, input.clone(), 401);
        post("", path, json!({}), 401);
        post("outsider", path, input, 403);
    }
    post(
        "dev",
        "history",
        json!({"organization":"alpha","space_id":"p","workflow_id":"demo","citations":[]}),
        400,
    );
    assert_eq!(
        post("dev", "history", history, 200)["KnowledgeContexts"][0]["actor"],
        "dev"
    );
    assert_eq!(
        post("dev", "list", scope.clone(), 200)["KnowledgeVersions"],
        json!([])
    );
    for (actor, op, status) in [
        ("dev", edit("plan", Some("case")), 200),
        ("dev", json!("test"), 200),
        ("dev", json!("approve"), 403),
        ("peer", json!("approve"), 200),
        ("ops", json!("enable"), 200),
    ] {
        post(
            actor,
            "change",
            change("skill", 1, op)["KnowledgeChange"].clone(),
            status,
        );
    }
    let v = post("dev", "list", scope.clone(), 200);
    assert_eq!(v["KnowledgeVersions"][0]["approved_by"], "peer");
    assert_eq!(v["KnowledgeVersions"][0]["active"], true);
    let actions = |who| post(who, "list", scope.clone(), 200)["KnowledgeActions"].clone();
    assert_eq!(actions("dev"), json!({"edit":true,"versions":[[]]}));
    assert_eq!(
        actions("ops"),
        json!({"edit":false,"versions":[["disable"]]})
    );
    for who in ["peer", "dev"] {
        let version = if who == "peer" { 2 } else { 3 };
        for op in [edit("next", Some("case")), json!("test")] {
            post(
                who,
                "change",
                change("skill", version, op)["KnowledgeChange"].clone(),
                200,
            );
        }
    }
    assert_eq!(actions("peer")["versions"], json!([[], [], ["approve"]]));
    assert_eq!(actions("dev")["versions"], json!([[], [], []]));
    post(
        "peer",
        "change",
        change("skill", 2, json!("approve"))["KnowledgeChange"].clone(),
        400,
    );
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn private(path: &Path, bytes: impl AsRef<[u8]>) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn install(r: &Rig, addr: &str, short_deadline: bool) -> String {
    fs::remove_file(r.0.join("tools/kb.toml")).unwrap();
    let id = "org.rongos.toolsvc";
    let (bundle, _) = write_bundle(&r.0, id, "1.0.0");
    let c = bundle.join("Contents");
    let info = c.join("Info.plist");
    fs::write(
        &info,
        fs::read_to_string(&info).unwrap().replace(
            "</dict>",
            "<key>RongOSTools</key><array><string>Contents/Tools/kb.toml</string></array></dict>",
        ),
    )
    .unwrap();
    fs::create_dir(c.join("Tools")).unwrap();
    let mut plugin = include_str!("../../../../deploy/tools.d/stage1-kb-docs.toml")
        .replace("127.0.0.1:9200", addr);
    if short_deadline {
        plugin = plugin.replace("default_wall_ms = 15000", "default_wall_ms = 200");
    }
    fs::write(c.join("Tools/kb.toml"), plugin).unwrap();
    let digest = rongos_app::Bundle::open(&bundle)
        .unwrap()
        .content_digest()
        .unwrap();
    let path = r.0.join("var/lib/rongos/apps/registry.json");
    let mut reg = rongos_app::AppRegistry::load(&path).unwrap();
    reg.register(record(&r.0, id, bundle, "1.0.0", digest.clone(), true))
        .unwrap();
    reg.save_atomic(&path).unwrap();
    digest
}
#[test]
fn controlled_toolsvc_roundtrip() {
    // 只在独立子进程启用受控配置，不影响同一测试二进制的其他服务。
    if std::env::var_os("KB_TEST_CHILD").is_none() {
        let build = Command::new(env!("CARGO"))
            .args([
                "build",
                "--locked",
                "--offline",
                "-p",
                "rongos-toolsvc",
                "-p",
                "agent-worker",
                "--message-format=json",
            ])
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let bin = String::from_utf8(build.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find_map(|v| {
                v["executable"]
                    .as_str()
                    .filter(|p| p.ends_with("/rongos-toolsvc"))
                    .map(String::from)
            })
            .unwrap();
        for case in [
            "ordinary", "window", "timeout", "discard", "logs", "worker", "original",
        ] {
            assert!(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "controlled_kb::controlled_toolsvc_roundtrip",
                        "--nocapture"
                    ])
                    .env("TMPDIR", std::env::temp_dir().canonicalize().unwrap())
                    .env("KB_CASE", case)
                    .env("KB_TEST_CHILD", &bin)
                    .status()
                    .unwrap()
                    .success(),
                "failed case {case}"
            );
        }
        return;
    }
    let r = Rig::new();
    let addr = address();
    let case = std::env::var("KB_CASE").unwrap_or_else(|_| "original".into());
    if case == "ordinary" {
        ordinary_wait_handoff();
        return;
    }
    let barrier = (case == "window").then(|| TcpListener::bind("127.0.0.1:0").unwrap());
    let endpoint = barrier
        .as_ref()
        .map(|l| l.local_addr().unwrap().to_string())
        .unwrap_or_else(|| addr.clone());
    // 只让独立的拒绝用例使用短预算。容量竞争和服务端丢弃都走发货插件。
    let digest = install(&r, &endpoint, case == "timeout");
    let base = r.0.canonicalize().unwrap();
    for p in ["", "kb-private", "originals", "index"] {
        let path = base.join(p);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let dir = base.join("kb-private");
    let key = factoryd::auth::generate_token().unwrap();
    let hash = sha256_hex(key.as_bytes());
    let secret = dir.join("project-p.key");
    let config = dir.join("routes.json");
    let route = json!({"url":format!("http://{endpoint}/mcp"),"bundle_digest":digest,"grants":[{"organization":"alpha","project":"p","space_id":"p","file":"project-p.key","token_sha256":hash}]});
    private(&config, route.to_string());
    private(&secret, format!("kb-v1\n{key}\n"));
    let raw = "first\u{c}needle private-sentence";
    private(&base.join("originals/guide.txt"), raw);
    private(
        &base.join("discovery"),
        factoryd::auth::generate_token().unwrap(),
    );
    let catalog = |version: u64, allowed: bool| {
        let readable = if allowed { json!(["guide"]) } else { json!([]) };
        private(&base.join("catalog"),json!({"documents":[{"id":"guide","version":version,"kind":"text","path":"guide.txt","sha256":sha256_hex(raw.as_bytes())}],"grants":[{"subject":"alpha-p","token_sha256":hash,"readable":readable}]}).to_string());
    };
    catalog(1, true);
    let gw = base.join("gw");
    let listener = std::os::unix::net::UnixListener::bind(&gw).unwrap();
    listener.set_nonblocking(true).unwrap();
    let audit = base.join("toolsvc.log");
    let mut server = Server(
        Command::new(std::env::var_os("KB_TEST_CHILD").unwrap())
            .stderr(fs::File::create(&audit).unwrap())
            .env(abi::ENV_AID, "71")
            .env("RONGOS_GATEWAY_SOCK", &gw)
            .arg("--listen")
            .arg(&addr)
            .arg("--token-file")
            .arg(base.join("discovery"))
            .arg("--kb-root")
            .arg(base.join("originals"))
            .arg("--kb-index")
            .arg(base.join("index"))
            .arg("--kb-catalog")
            .arg(base.join("catalog"))
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        if TcpStream::connect(&addr).is_ok() {
            break;
        }
        assert!(server.0.try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(10));
    }
    TcpStream::connect(&addr).unwrap();
    std::env::set_var("RONGOS_MANAGED_KB", "1");
    std::env::set_var("RONGOS_FACTORY_CONTROLLED_KB", "1");
    std::env::set_var(
        "RONGOS_APP_REGISTRY",
        base.join("var/lib/rongos/apps/registry.json"),
    );
    if case == "worker" {
        std::env::set_var("RONGOS_FACTORY_SOCK", base.join("proxy"));
    }
    let mut s = r.open();
    let aid = create(&r, &mut s, "kb-work");
    let budget = factory_toolbus::proxy::wall_limit_ms(&s.proxy.grants[&aid].bound["kb.docs"]);
    assert_eq!(budget, if case == "timeout" { 200 } else { 15000 });
    let spawned = format!("{:?}", s.runtime.spawned.lock().unwrap());
    let foreign = call(
        &mut s,
        4,
        Req::WorkflowCreate {
            id: "other-work".into(),
            space_id: "q".into(),
            title: "demo".into(),
            description: "other".into(),
            workspace: base.join("workspaces/w").display().to_string(),
            line: None,
        },
    );
    assert!(matches!(foreign, Resp::Workflow(_)), "{foreign:?}");
    export(&s, 2);
    assert!(matches!(
        call(
            &mut s,
            4,
            Req::ToolProxy(ToolProxyRequest::Invoke {
                aid: 2,
                slot: "kb.docs".into(),
                method: "kb_search".into(),
                arguments: json!({"query":"needle"})
            })
        ),
        Resp::ToolProxy(ToolProxyResponse::Err { .. })
    ));
    let svc = Arc::new(Mutex::new(s));
    let search = |args: Value| {
        factoryd::handle_uds_unlocked(
            &svc,
            UdsCaller {
                uid: 1,
                gid: 1,
                pid: Some(41),
            },
            Req::ToolProxy(ToolProxyRequest::Invoke {
                aid,
                slot: "kb.docs".into(),
                method: "kb_search".into(),
                arguments: args,
            }),
        )
    };
    let query = || search(json!({"query":"needle"}));
    let hits = |r: Resp| match r {
        Resp::ToolProxy(ToolProxyResponse::Result { ok: true, output }) => {
            serde_json::from_str::<Value>(output["content"][0]["text"].as_str().unwrap()).unwrap()
                ["hits"]
                .clone()
        }
        _ => panic!("expected a real controlled result, got {r:?}"),
    };
    let refused = |response: Resp| {
        assert!(
            matches!(
                response,
                Resp::ToolProxy(ToolProxyResponse::Err { .. }) | Resp::Err { .. }
            ),
            "unexpected success"
        );
    };
    if case == "worker" {
        let spec = svc.lock().unwrap().runtime.spawned.lock().unwrap()[0].clone();
        exercise_worker(&svc, &spec, &base, aid);
        return;
    }
    if let Some(relay) = barrier {
        // Toolsvc closes each connection. DELETE proves the client consumed tools/call.
        let swap = Arc::new(Mutex::new(None::<Vec<u8>>));
        let change = swap.clone();
        let path = base.join("catalog");
        let deletes = Arc::new(AtomicUsize::new(0));
        let seen = deletes.clone();
        let unlocked = svc.clone();
        std::thread::spawn(move || {
            for stream in relay.incoming() {
                let mut client = stream.unwrap();
                let mut first = [0; 6];
                if client.read_exact(&mut first).is_err() {
                    continue;
                }
                assert!(
                    unlocked.try_lock().is_ok(),
                    "network I/O inside service lock"
                );
                if &first == b"DELETE" {
                    seen.fetch_add(1, Ordering::SeqCst);
                    if let Some(bytes) = change.lock().unwrap().take() {
                        private(&path.with_extension("new"), bytes);
                        fs::rename(path.with_extension("new"), &path).unwrap();
                    }
                }
                let mut up = TcpStream::connect(&addr).unwrap();
                up.write_all(&first).unwrap();
                let mut read = client.try_clone().unwrap();
                let mut write = up.try_clone().unwrap();
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut read, &mut write);
                });
                let _ = std::io::copy(&mut up, &mut client);
                let _ = client.shutdown(std::net::Shutdown::Both);
            }
        });
        assert_eq!(hits(query())[0]["version"], 1);
        let mut current: Value =
            serde_json::from_slice(&fs::read(base.join("catalog")).unwrap()).unwrap();
        current["grants"][0]["readable"] = json!([]);
        *swap.lock().unwrap() = Some(serde_json::to_vec(&current).unwrap());
        let revoked = query();
        assert!(swap.lock().unwrap().is_none());
        catalog(1, true);
        current["grants"][0]["readable"] = json!(["guide"]);
        current["documents"][0]["version"] = json!(2);
        *swap.lock().unwrap() = Some(serde_json::to_vec(&current).unwrap());
        let request = serde_json::from_value(json!({"KnowledgeHistory":{
            "organization":"alpha", "space_id":"p", "workflow_id":"kb-work"
        }}))
        .unwrap();
        let reader = UdsCaller {
            uid: 1,
            gid: 1,
            pid: Some(41),
        };
        let Resp::KnowledgeContexts(rows) = factoryd::handle_uds_unlocked(&svc, reader, request)
        else {
            panic!("missing history response")
        };
        let rows = serde_json::to_value(rows).unwrap();
        assert!(swap.lock().unwrap().is_none());
        let count = r
            .open()
            .snapshot()
            .knowledge
            .task(aid)
            .unwrap()
            .searches
            .len();
        assert_eq!(hits(query())[0]["version"], 2);
        eprintln!(
            "after DELETE searches={count} hidden={}",
            rows[0]["searches"] == json!([])
        );
        refused(revoked);
        assert_eq!(count, 1);
        assert_eq!(rows[0]["searches"], json!([]));
        assert_eq!(
            deletes.load(Ordering::SeqCst),
            4,
            "DELETE after final confirmation"
        );
        current["embedding"] =
            json!({"allow":true,"model":"fixture","version":"v1","dimensions":2,"max_tokens":1024});
        private(&base.join("catalog"), current.to_string());
        current["documents"][0]["version"] = json!(3);
        *swap.lock().unwrap() = Some(serde_json::to_vec(&current).unwrap());
        std::thread::scope(|threads| {
            let running = threads.spawn(query);
            let mut stream = accept_gateway(&listener);
            let abi::GatewayRequest::Embedding { inputs, .. } = abi::read_msg(&mut stream).unwrap()
            else {
                panic!()
            };
            abi::write_msg(
                &mut stream,
                &abi::GatewayResponse::EmbeddingResult {
                    ok: true,
                    vectors: vec![vec![1., 0.]; inputs.len()],
                    dimensions: 2,
                    input_tokens: 13,
                    reconciliation_id: None,
                },
            )
            .unwrap();
            refused(running.join().unwrap());
        });
        assert!(swap.lock().unwrap().is_none());
        assert_eq!(deletes.load(Ordering::SeqCst), 5);
        let restored = r.open().snapshot();
        let stored = restored.knowledge.task(aid).unwrap();
        assert_eq!(stored.searches.len(), 2);
        assert_eq!(stored.discarded.len(), 1);
        assert_eq!(
            stored.discarded[0].usage,
            factory_core::knowledge::Usage::Settled { input_tokens: 13 }
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        return;
    }
    assert_eq!(hits(query())[0]["version"], 1);
    if case == "logs" {
        catalog(1, false);
        std::env::remove_var("RONGOS_FACTORY_CONTROLLED_KB");
        let state = svc.lock().unwrap().snapshot();
        for req in [
            Req::WorkflowRetryStage {
                id: "kb-work".into(),
            },
            Req::WorkflowAdvance {
                id: "kb-work".into(),
                artifact: None,
            },
        ] {
            svc.lock().unwrap().wal.compact(&state).unwrap();
            let mut restored = r.open();
            restored.runtime.exit(aid, 0);
            restored
                .runtime
                .log_texts
                .lock()
                .unwrap()
                .insert(aid, "PREVIEW-777 guide:1:1 ANSWER-888".into());
            let out = call(&mut restored, 1, req);
            assert!(matches!(out, Resp::Workflow(_)), "{out:?}");
            // 重启后 MockRuntime 从 1 分配，当前普通派发标签也无法证明复用日志归属。
            for pass in 0..2 {
                let spec = restored.runtime.spawned.lock().unwrap()[0].clone();
                let prompt = spec.args.last().unwrap();
                for term in ["PREVIEW-777", "guide:1:", "ANSWER-888"] {
                    assert!(!prompt.contains(term), "old log {term}");
                }
                if pass == 0 {
                    export(&restored, aid);
                    restored = r.open();
                    restored.runtime.exit(aid, 0);
                    restored
                        .runtime
                        .log_texts
                        .lock()
                        .unwrap()
                        .insert(aid, "PREVIEW-777 guide:1:1 ANSWER-888".into());
                    let out = call(
                        &mut restored,
                        1,
                        Req::WorkflowRetryStage {
                            id: "kb-work".into(),
                        },
                    );
                    assert!(matches!(out, Resp::Workflow(_)), "{out:?}");
                }
            }
        }
        return;
    }
    refused(search(
        json!({"query":"needle","subject":"other","citations":[]}),
    ));
    *svc.lock().unwrap() = r.open();
    let history = || contexts(&mut svc.lock().unwrap(), "kb-work")[0]["searches"].clone();
    let saved = history();
    assert_eq!(saved.as_array().unwrap().len(), 1);
    let hit = &saved[0]["hits"][0];
    assert_eq!(hit["location"]["page"], 2);
    assert_eq!(hit["sha256"], sha256_hex(raw.as_bytes()));
    assert_eq!(hit["version"], 1);
    assert!(hit["fragment_id"].as_str().unwrap().starts_with("guide:1:"));
    assert_eq!(saved[0]["retrieval"]["usage"]["status"], "not_requested");
    assert_eq!(saved[0]["index_revision"].as_str().unwrap().len(), 64);
    // 生产 LocalToolExecutor、真实恢复与 HTTP 入口都走同一代理。
    let mut prod = FactoryService::new(
        MockRuntimeClient::default(),
        base.join("state.json"),
        base.join("tools"),
        base.join("shared"),
        base.join("workspaces"),
    )
    .unwrap()
    .with_memberships(&base.join("members.toml"))
    .unwrap();
    prod.proc_dir = base.join("proc");
    prod.tokens
        .insert("reader", "dev".into(), ActorRole::Developer)
        .unwrap();
    let prod = Arc::new(Mutex::new(prod));
    let args = || {
        Req::ToolProxy(ToolProxyRequest::Invoke {
            aid,
            slot: "kb.docs".into(),
            method: "kb_search".into(),
            arguments: json!({"query":"needle"}),
        })
    };
    assert_eq!(
        hits(factoryd::handle_uds_unlocked(
            &prod,
            UdsCaller {
                uid: 1,
                gid: 1,
                pid: Some(41)
            },
            args()
        ))[0]["version"],
        1
    );
    let mut prod = prod.lock().unwrap();
    let history_req = || {
        serde_json::from_value(json!({"KnowledgeHistory":{"organization":"alpha","space_id":"p","workflow_id":"kb-work"}})).unwrap()
    };
    let pending = prod
        .begin_http(Some("Bearer reader"), history_req())
        .unwrap();
    prod.tokens = factoryd::auth::TokenStore::empty();
    let revoked = prod.finish_locked(pending);
    let audited = prod.audits.last().is_some_and(|e| {
        !e.allowed
            && e.actor == "dev"
            && e.target == "knowledge"
            && e.action == factory_core::governance::Action::KnowledgeRead
            && !e.reason.contains("reader")
    });
    drop(prod);
    *svc.lock().unwrap() = r.open();
    let mut other = svc
        .lock()
        .unwrap()
        .tools
        .get_slot("kb.docs")
        .unwrap()
        .clone();
    other.slot = "other.docs".into();
    other.transport = factory_toolbus::ToolTransport::McpHttp {
        url: "http://127.0.0.1:1/mcp".into(),
        auth_token_file: Some(secret.display().to_string()),
    };
    let registered = call(&mut svc.lock().unwrap(), 0, Req::ToolRegister(other));
    assert!(
        matches!(registered, Resp::Err { .. }) && matches!(revoked, Resp::Err { .. }),
        "private plugin refused={}, revoked reader refused={}",
        matches!(registered, Resp::Err { .. }),
        matches!(revoked, Resp::Err { .. })
    );
    // 完整记录的派发号损坏时，恢复必须明确失败，原始 WAL 仍可修复。
    let wal = base.join("state.wal.jsonl");
    let intact = fs::read_to_string(&wal).unwrap();
    let broken = intact.replacen(
        "\"KnowledgeSearch\":{\"aid\":1,\"dispatch\":\"",
        "\"KnowledgeSearch\":{\"aid\":1,\"dispatch\":\"wrong-",
        1,
    );
    assert_ne!(broken, intact);
    fs::write(&wal, &broken).unwrap();
    let strict = svc.lock().unwrap().wal.load().is_err();
    assert_eq!(fs::read_to_string(&wal).unwrap(), broken);
    fs::write(&wal, &intact).unwrap();
    *svc.lock().unwrap() = r.open();
    assert_eq!(history().as_array().unwrap().len(), 2);
    let exchange = |during: &dyn Fn(), reconciliation_id: Option<u64>| {
        std::thread::scope(|scope| {
            let running = scope.spawn(query);
            let mut stream = accept_gateway(&listener);
            let abi::GatewayRequest::Embedding { inputs, .. } = abi::read_msg(&mut stream).unwrap()
            else {
                panic!("wrong request")
            };
            assert!(
                svc.try_lock().is_ok(),
                "service lock held during network call"
            );
            during();
            // 迟到用例必须先看到调用已拒绝，才能交付网关计量。
            if case == "timeout" {
                let wait = std::time::Instant::now();
                while !running.is_finished() {
                    assert!(wait.elapsed() < Duration::from_millis(800));
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            abi::write_msg(
                &mut stream,
                &abi::GatewayResponse::EmbeddingResult {
                    ok: true,
                    vectors: vec![vec![1., 0.]; inputs.len()],
                    dimensions: 2,
                    input_tokens: if reconciliation_id.is_some() { 0 } else { 13 },
                    reconciliation_id,
                },
            )
            .unwrap();
            if case == "timeout" {
                // 调用线程已返回，不能再靠 join 等待 Toolsvc 读完。保留连接直到对端消费帧并关闭。
                assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
            }
            running.join().unwrap()
        })
    };
    let metered = |during: &dyn Fn()| exchange(during, None);
    if case == "timeout" {
        let prior = svc
            .lock()
            .unwrap()
            .snapshot()
            .knowledge
            .task(aid)
            .unwrap()
            .clone();
        // 暂停隔离的本机服务一秒。生产客户端的两条路径都应在插件预算内结束。
        let delayed = |check_history: bool| {
            let pid = server.0.id() as i32;
            std::thread::scope(|scope| {
                assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
                scope.spawn(move || {
                    std::thread::sleep(Duration::from_secs(1));
                    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
                });
                let start = std::time::Instant::now();
                let closed = if check_history {
                    history() == json!([])
                } else {
                    matches!(query(), Resp::ToolProxy(ToolProxyResponse::Err { .. }))
                };
                let ms = start.elapsed().as_millis();
                eprintln!("history={check_history} delayed call {ms} ms, closed={closed}");
                closed && ms < 800
            })
        };
        let budgets = [delayed(false), delayed(true)];
        assert_eq!(budgets, [true, true]);
        let mut late: Value =
            serde_json::from_slice(&fs::read(base.join("catalog")).unwrap()).unwrap();
        late["embedding"] =
            json!({"allow":true,"model":"fixture","version":"v3","dimensions":2,"max_tokens":1024});
        private(&base.join("catalog"), late.to_string());
        let start = std::time::Instant::now();
        refused(metered(&|| {}));
        assert!(start.elapsed() < Duration::from_millis(800));
        let start = std::time::Instant::now();
        loop {
            let events: Vec<Value> = fs::read_to_string(&audit)
                .unwrap()
                .lines()
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .filter(|v| v["receipt"].is_string())
                .collect();
            if !events.is_empty() {
                eprintln!("late event: {}", events[0]);
                assert_eq!(events.len(), 1);
                assert_eq!(
                    events[0]["usage"],
                    json!({"status":"settled","input_tokens":13})
                );
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(4),
                "late receipt missing"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let restarted = r.open().snapshot();
        let task = restarted.knowledge.task(aid).unwrap();
        assert_eq!(task.searches, prior.searches);
        assert_eq!(task.discarded, prior.discarded);
        return;
    }
    let hidden = || assert!(!history().to_string().contains("guide"));
    catalog(1, false);
    assert_eq!(hits(query()), json!([]));
    hidden();
    catalog(2, true);
    assert_eq!(hits(query())[0]["version"], 2);
    assert!(!history().to_string().contains("guide:1:"));
    fs::remove_file(&secret).unwrap();
    refused(query());
    hidden();
    private(&secret, format!("kb-v1\n{key}\n"));
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    refused(query());
    hidden();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    for (from, to) in [
        ("\"p\"", "\"q\""),
        ("alpha", "beta"),
        (&addr, "127.0.0.1:1"),
        (&digest, "bad"),
    ] {
        private(&config, route.to_string().replace(from, to));
        refused(query());
        hidden();
    }
    fs::remove_file(&config).unwrap();
    refused(query());
    hidden();
    private(&config, route.to_string());
    assert_eq!(hits(query())[0]["version"], 2);
    let members = base.join("members.toml");
    let original = fs::read_to_string(&members).unwrap();
    let pending = svc.lock().unwrap().begin_uds(
        UdsCaller {
            uid: 1,
            gid: 1,
            pid: Some(41),
        },
        args(),
    );
    fs::write(
        &members,
        original.replace("principal=\"dev\"", "principal=\"removed\""),
    )
    .unwrap();
    refused(svc.lock().unwrap().finish_locked(pending));
    refused(query());
    reject(send(
        &mut svc.lock().unwrap(),
        1,
        json!({"KnowledgeHistory":{"organization":"alpha","space_id":"p","workflow_id":"kb-work"}}),
    ));
    fs::write(
        &members,
        original.replace("policy_version=1", "policy_version=2"),
    )
    .unwrap();
    assert_eq!(hits(query())[0]["version"], 2);
    // 实际热换空间凭据并走混合检索。只有网关回包用本地替身。
    let replacement = factoryd::auth::generate_token().unwrap();
    let new_hash = sha256_hex(replacement.as_bytes());
    let mut next: Value = serde_json::from_slice(&fs::read(base.join("catalog")).unwrap()).unwrap();
    next["grants"][0]["token_sha256"] = json!(new_hash);
    next["embedding"] =
        json!({"allow":true,"model":"fixture","version":"v3","dimensions":2,"max_tokens":1024});
    private(&base.join("catalog"), next.to_string());
    refused(query());
    hidden();
    private(&secret, format!("kb-v1\n{replacement}\n"));
    refused(query());
    private(&config, route.to_string().replace(&hash, &new_hash));
    if case == "discard" {
        let initial = r.open().snapshot().knowledge.task(aid).unwrap().clone();
        for pending in [None, Some(42)] {
            let mut changed = next.clone();
            if pending.is_some() {
                changed["documents"][0]["version"] = json!(3);
            } else {
                changed["grants"][0]["readable"] = json!([]);
            }
            let resp = exchange(
                &|| private(&base.join("catalog"), changed.to_string()),
                pending,
            );
            assert!(!format!("{resp:?}").contains("receipt"));
            refused(resp);
            private(&base.join("catalog"), next.to_string());
        }
        let mut state = r.open().snapshot();
        let ctx = state.knowledge.task(aid).unwrap();
        assert_eq!(ctx.searches, initial.searches);
        let events = fs::read_to_string(&audit)
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["outcome"] == "discarded")
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 2);
        assert_eq!(ctx.discarded.len(), 2);
        for (i, event) in events.iter().enumerate() {
            let usage = if i == 0 {
                json!({"status":"settled","input_tokens":13})
            } else {
                json!({"status":"unknown","reconciliation_id":42})
            };
            assert_eq!(
                serde_json::to_value(&ctx.discarded[i]).unwrap(),
                json!({"receipt":event["receipt"],"usage":usage})
            );
        }
        let item = ctx.discarded[1].clone();
        state
            .knowledge
            .record_discard(&initial.dispatch_id, &item)
            .unwrap();
        assert_eq!(state.knowledge.task(aid).unwrap().discarded.len(), 2);
        return;
    }
    assert_eq!(hits(metered(&|| {}))[0]["version"], 2);
    let h = history();
    let last = &h.as_array().unwrap().last().unwrap()["retrieval"];
    assert_eq!(last["model_version"], "v3");
    assert_eq!(last["mode"], "hybrid");
    assert_eq!(last["usage"]["input_tokens"], 13);
    assert!(last["receipt"].is_string());
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let before = contexts(&mut svc.lock().unwrap(), "kb-work")[0].clone();
    let stored_before = svc
        .lock()
        .unwrap()
        .snapshot()
        .knowledge
        .task(aid)
        .unwrap()
        .searches
        .clone();
    let removed = original
        .replace("policy_version=1", "policy_version=2")
        .replace("principal=\"dev\"", "principal=\"removed\"");
    refused(metered(&|| fs::write(&members, &removed).unwrap()));
    fs::write(
        &members,
        original.replace("policy_version=1", "policy_version=3"),
    )
    .unwrap();
    *svc.lock().unwrap() = r.open();
    let after = contexts(&mut svc.lock().unwrap(), "kb-work")[0].clone();
    assert_eq!(after["dispatch_id"], before["dispatch_id"]);
    assert_eq!(after["searches"], before["searches"]);
    let evidence_ok = after["discarded"].as_array().is_some_and(|rows| {
        rows.len() == 1
            && rows[0]["receipt"].as_str().is_some_and(|r| r.len() == 32)
            && rows[0]["usage"] == json!({"status":"settled","input_tokens":13})
            && rows[0].as_object().unwrap().len() == 2
    });
    let denied_by_rule = metered(&|| {
        let mut guard = svc.lock().unwrap();
        publish(&mut guard, "rule", 1, "block");
    });
    let rule_ok = matches!(&denied_by_rule,Resp::ToolProxy(ToolProxyResponse::Err{message,..}) if message.contains("policy@1") && message.contains("R-1"));
    refused(denied_by_rule);
    let rule_audit = svc.lock().unwrap().proxy.audit_log.last().is_some_and(|e| {
        !e.allowed
            && e.deny_reason == "mandatory_rule"
            && e.detail.contains("policy@1")
            && e.detail.contains("R-1")
    });
    eprintln!("metered={evidence_ok} rule={rule_ok} rule_audit={rule_audit} read_audit={audited} strict_wal={strict}");
    assert!(evidence_ok && rule_ok && rule_audit && audited && strict);
    *svc.lock().unwrap() = r.open();
    let post = contexts(&mut svc.lock().unwrap(), "kb-work")[0].clone();
    assert_eq!(post["discarded"].as_array().unwrap().len(), 2);
    assert_eq!(post["discarded"][0], after["discarded"][0]);
    assert_ne!(
        post["discarded"][0]["receipt"],
        post["discarded"][1]["receipt"]
    );
    assert_eq!(post["searches"], json!([]));
    refused(query());
    hidden();
    let mut guard = svc.lock().unwrap();
    let mut snap = guard.snapshot();
    let dispatch = before["dispatch_id"].as_str().unwrap().to_owned();
    let stored = snap.knowledge.task(aid).unwrap();
    assert_eq!(stored.searches, stored_before);
    let settled = stored.searches.last().unwrap().clone();
    let mut same = snap.knowledge.clone();
    let unique = same.record_search(aid, &dispatch, &settled).is_ok()
        && same.task(aid).unwrap().searches.len() == stored.searches.len();
    let mut detached = snap.clone();
    detached
        .apply(&factory_core::wal::FactoryWalOp::ToolRevoke { aid })
        .unwrap();
    let op = factory_core::wal::FactoryWalOp::KnowledgeDiscarded {
        dispatch: dispatch.clone(),
        item: factory_core::knowledge::Discarded {
            receipt: "f".repeat(32),
            usage: factory_core::knowledge::Usage::Unknown {
                reconciliation_id: Some(42),
            },
        },
    };
    detached.apply(&op).unwrap();
    detached.apply(&op).unwrap();
    assert_eq!(
        detached
            .knowledge
            .contexts
            .iter()
            .find(|c| c.dispatch_id == dispatch)
            .unwrap()
            .discarded
            .len(),
        3
    );
    assert!(detached.knowledge.task(aid).is_none());
    assert_eq!(guard.proxy.executor.0.load(Ordering::SeqCst), 0);
    // 同 UID 的 stdio 子进程即使只用于探活也能读服务私有文件。
    let marker = base.join("spawned");
    let _ = factory_toolbus::proxy::probe_mcp_stdio(
        "/usr/bin/touch",
        &[marker.display().to_string()],
        &Default::default(),
        Duration::from_secs(1),
    );
    assert!(
        !marker.exists(),
        "controlled mode spawned an unsandboxed plugin"
    );
    let tools = call(
        &mut guard,
        1,
        Req::ToolProxy(ToolProxyRequest::ListTools { aid }),
    );
    let mut evidence = format!("{spawned}{tools:?}{saved}");
    for file in ["audit.jsonl", "state.wal.jsonl", "state.json"] {
        evidence.push_str(&fs::read_to_string(base.join(file)).unwrap_or_default());
    }
    for term in [
        &key,
        &replacement,
        "project-p.key",
        "kb-private",
        "private-sentence",
        "needle",
    ] {
        assert!(!evidence.contains(term), "private data exposed");
    }
    // 先验证停机，再从恢复后的派发构造容量竞争。
    ok(send(&mut guard, 3, change("rule", 1, json!("disable"))));
    drop(guard);
    fail_once_on_revocation(&r, &svc, &metered, aid);
    // 恢复更高版本的成员许可后，继续验证在途回执容量。
    fs::write(
        &members,
        original.replace("policy_version=1", "policy_version=4"),
    )
    .unwrap();
    *svc.lock().unwrap() = r.open();
    snap = svc.lock().unwrap().snapshot();
    let i = snap.knowledge.live[&aid];
    let c = &mut snap.knowledge.contexts[i];
    let sample = c.searches[0].clone();
    c.searches.resize(256, sample);
    // 先在磁盘准备并重开满额快照。当前服务仍未满，收到网关请求才切换，
    // 回包前不再依赖磁盘速度。250 ms 显式跨过旧测试的整个时限。
    assert_eq!(c.discarded.len(), 2);
    assert!(
        svc.lock()
            .unwrap()
            .snapshot()
            .knowledge
            .task(aid)
            .unwrap()
            .searches
            .len()
            < 256
    );
    svc.lock().unwrap().wal.compact(&snap).unwrap();
    let ready = Mutex::new(Some(r.open()));
    let audit_start = fs::metadata(&audit).unwrap().len() as usize;
    refused(metered(&|| {
        let start = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(250));
        *svc.lock().unwrap() = ready.lock().unwrap().take().unwrap();
        assert!(start.elapsed() > Duration::from_millis(200));
        eprintln!(
            "capacity budget={budget} ms, switched before gateway reply in {:?}",
            start.elapsed()
        );
    }));
    assert!(ready.into_inner().unwrap().is_none());
    let restored = r.open().snapshot();
    let final_ctx = restored.knowledge.task(aid).unwrap();
    assert_eq!(final_ctx.searches.len(), 256);
    assert_eq!(final_ctx.discarded.len(), 3);
    assert_eq!(final_ctx.dispatch_id, dispatch);
    let events: Vec<Value> = fs::read_to_string(&audit).unwrap()[audit_start..]
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["receipt"].is_string())
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0]["usage"],
        json!({"status":"settled","input_tokens":13})
    );
    eprintln!(
        "capacity searches=256 discarded=3 Toolsvc receipt={} factoryd receipt={}",
        events[0]["receipt"], final_ctx.discarded[2].receipt
    );
    assert_eq!(
        serde_json::to_value(&final_ctx.discarded[2]).unwrap(),
        json!({"receipt":events[0]["receipt"],"usage":{"status":"settled","input_tokens":13}})
    );
    assert!(unique, "replaying a settled receipt counted it twice");
}

// 仅测试夹具。首次压缩打开 FIFO 后摘掉目录项，再排空大于管道缓冲的快照。
// 第一次 sync 或 rename 必失败，若错误地再次压缩则可正常创建临时文件。
fn fail_once_on_revocation(
    r: &Rig,
    svc: &Arc<Mutex<Service>>,
    metered: &dyn Fn(&dyn Fn()) -> Resp,
    aid: u32,
) {
    use std::os::unix::fs::OpenOptionsExt;
    let state = r.0.join("state.json");
    let wal = r.0.join("state.wal.jsonl");
    let members = r.0.join("members.toml");
    let saved = fs::read_to_string(&members).unwrap();
    let tmp = state.with_extension(format!("json.{}.tmp", std::process::id()));
    let key = factory_core::revocation::RevocationKey {
        organization: "alpha".into(),
        space: "p".into(),
        principal: "dev".into(),
        post: "dev".into(),
    };
    let mut s = svc.lock().unwrap();
    s.wal = factory_core::wal::FactoryWal::new(state.clone(), 1);
    s.wal.compact(&s.snapshot()).unwrap();
    let original = fs::read(&state).unwrap();
    let audit = s.proxy.audit_log.len();
    let receipts = s.snapshot().knowledge.task(aid).unwrap().discarded.len();
    s.workflows.get_mut("kb-work").unwrap().description = "x".repeat(2 * 1024 * 1024);
    drop(s);
    let name = std::ffi::CString::new(tmp.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let mut pipe = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&tmp)
        .unwrap();
    let response = std::thread::scope(|scope| {
        let drain = scope.spawn(|| {
            let start = std::time::Instant::now();
            let mut buf = [0; 65536];
            let mut drained = 0;
            loop {
                assert!(
                    start.elapsed() < Duration::from_secs(6),
                    "missing or stalled compaction"
                );
                match pipe.read(&mut buf) {
                    Ok(0) if drained > 0 => break,
                    Ok(0) => std::thread::yield_now(),
                    Ok(n) => {
                        if drained == 0 {
                            fs::remove_file(&tmp).unwrap();
                        }
                        drained += n;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::yield_now()
                    }
                    Err(e) => panic!("compaction pipe: {e}"),
                }
            }
            assert!(drained > 2 * 1024 * 1024);
        });
        let result = metered(&|| {
            fs::write(
                &members,
                saved.replace("principal=\"dev\"", "principal=\"removed\""),
            )
            .unwrap()
        });
        drain.join().unwrap();
        result
    });
    let stopped = svc.lock().unwrap();
    assert!(stopped.is_halted());
    let bytes = fs::read_to_string(&wal).unwrap();
    let unchanged = fs::read(&state).unwrap() == original;
    let eio = matches!(response, Resp::Err { code: abi::EIO, .. });
    let no_audit = stopped.proxy.audit_log.len() == audit;
    drop(stopped);
    fs::write(&members, saved).unwrap();
    let mut reopened = r.open();
    let water = reopened.revocations.revoked_through(&key);
    eprintln!("halted EIO={eio} WAL lines={} snapshot unchanged={unchanged} no proxy audit={no_audit} restored watermark={water}",bytes.lines().count());
    assert!(eio && unchanged && no_audit);
    assert_eq!(water, 3);
    assert_eq!(bytes.lines().count(), 2);
    assert!(bytes.contains("RevocationAdvance"));
    assert!(!bytes.contains("KnowledgeDiscarded"));
    assert_eq!(
        reopened
            .snapshot()
            .knowledge
            .task(aid)
            .unwrap()
            .discarded
            .len(),
        receipts
    );
    reject(send(
        &mut reopened,
        1,
        json!({"KnowledgeList":{"organization":"alpha","space_id":"p"}}),
    ));
}

#[test]
fn oversized_history_has_bounded_continuation() {
    let r = Rig::new();
    let mut s = r.open();
    publish(&mut s, "skill", 1, "plan");
    fs::write(r.0.join("workspaces/w/file"), b"data").unwrap();
    create(&r, &mut s, "many");
    let mut snap = s.snapshot();
    let ctx = &mut snap.knowledge.contexts[0];
    let files = &mut ctx.files.as_mut().unwrap().entries;
    let file = files[0].clone();
    files.resize(800, file);
    let count = 17 * 1024 * 1024 / serde_json::to_vec(ctx).unwrap().len() + 1;
    let copy = ctx.clone();
    snap.knowledge.contexts.resize(count, copy);
    for (i, c) in snap.knowledge.contexts.iter_mut().enumerate() {
        c.dispatch_id = format!("{i:064x}");
    }
    s.wal.compact(&snap).unwrap();
    drop(s);
    let mut s = r.open();
    let mut q = json!({"organization":"alpha","space_id":"p","workflow_id":"many"});
    let mut total = 0;
    loop {
        let response = send(&mut s, 1, json!({"KnowledgeHistory":q}));
        assert!(serde_json::to_vec(&response).unwrap().len() < 16 * 1024 * 1024);
        let v = serde_json::to_value(response).unwrap();
        let page = &v["KnowledgePage"];
        for c in page["contexts"].as_array().unwrap() {
            assert_eq!(c["dispatch_id"], format!("{total:064x}"));
            total += 1;
        }
        if page["next_offset"].is_null() {
            break;
        }
        assert_eq!(page["next_offset"], total);
        q["offset"] = json!(total);
    }
    assert_eq!(total, count);
}

fn ordinary_frame(args: &[String], aid: u32, tail: &str) -> String {
    let nonce = &args.windows(2).find(|a| a[0] == "--handoff").unwrap()[1];
    format!("[rongos-handoff-v1] {}\n", json!([aid, nonce, tail]))
}

#[test]
fn ordinary_retry_rejects_mixed_unframed_log_with_matching_proc() {
    let r = Rig::new();
    let mut s = r.open();
    let aid = create(&r, &mut s, "live");
    let path = s.proc_dir.join(aid.to_string());
    let proc = fs::read_to_string(&path).unwrap();
    let task = s.runtime.spawned.lock().unwrap()[0].labels["rongos.task"].clone();
    assert!(proc
        .lines()
        .any(|l| l == format!("label.rongos.task={task}")));
    s.runtime.set_state(aid, abi::AgentState::Running);
    s.runtime
        .log_texts
        .lock()
        .unwrap()
        .insert(aid, "foreign-history\nunfinished-current\n".into());
    assert!(matches!(call(&mut s, 1, retry()), Resp::Workflow(_)));
    assert_eq!(*s.runtime.killed_trees.lock().unwrap(), vec![aid]);
    assert_eq!(fs::read_to_string(path).unwrap(), proc);
    let spawned = s.runtime.spawned.lock().unwrap();
    let prompt = spawned[1].args.last().unwrap();
    assert!(!prompt.contains("foreign-history") && !prompt.contains("unfinished-current"));
    assert!(!prompt.contains("输出尾部"));
}

#[test]
fn ordinary_exit_reaped_during_logs_keeps_retry_and_advance_frame() {
    let mut retained = vec![];
    for req in [retry(), advance()] {
        let r = Rig::new();
        let mut s = r.open();
        let aid = create(&r, &mut s, "live");
        let spec = s.runtime.spawned.lock().unwrap()[0].clone();
        let path = s.proc_dir.join(aid.to_string());
        drop(s);
        let inner = MockRuntimeClient::default();
        assert_eq!(inner.spawn(&spec).unwrap(), aid);
        let mut s = r.open_with(FinalWrite {
            scenario: RetryScenario::ReapDuringLogs,
            inner,
            file: path.clone(),
        });
        // Info 先见 Zombie 并记入退出，Wait 恰在 Logs 读取中移除匹配项。
        assert!(s.workflows.get("live").unwrap().last_exit.is_none());
        s.runtime.inner.exit(aid, 0);
        let frame = ordinary_frame(&spec.args, aid, "ordinary-output");
        s.runtime
            .inner
            .log_texts
            .lock()
            .unwrap()
            .insert(aid, format!("foreign-history\n{frame}"));
        assert!(matches!(call(&mut s, 1, req), Resp::Workflow(_)));
        assert!(!path.exists());
        let spawned = s.runtime.inner.spawned.lock().unwrap();
        let prompt = spawned[1].args.last().unwrap();
        assert!(!prompt.contains("foreign-history"));
        retained.push(prompt.matches("ordinary-output").count());
    }
    assert_eq!(retained, [1, 1]);
}

#[test]
fn bundle_dispatch_modes() {
    if std::env::var_os("KB_MODE_CHILD").is_none() {
        assert!(Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "controlled_kb::bundle_dispatch_modes",
                "--nocapture"
            ])
            .env("KB_MODE_CHILD", "1")
            .status()
            .unwrap()
            .success());
        return;
    }
    let mut checks = vec![];
    for controlled in [false, true] {
        for active in [false, true] {
            std::env::remove_var("RONGOS_MANAGED_KB");
            std::env::remove_var("RONGOS_FACTORY_CONTROLLED_KB");
            std::env::remove_var("RONGOS_FACTORY_SOCK");
            std::env::remove_var("RONGOS_TOOL_PROXY_SOCK");
            std::env::remove_var("RONGOS_APP_REGISTRY");
            let r = Rig::new();
            install(&r, &address(), false);
            std::env::set_var("RONGOS_MANAGED_KB", "1");
            std::env::set_var(
                "RONGOS_APP_REGISTRY",
                r.0.join("var/lib/rongos/apps/registry.json"),
            );
            if controlled {
                std::env::set_var("RONGOS_FACTORY_CONTROLLED_KB", "1");
            }
            let mut s = r.open();
            if active {
                publish(&mut s, "skill", 1, "plan");
            }
            let aid = create(&r, &mut s, "live");
            let sock = factoryd::factory_sock_path();
            let args = s.runtime.spawned.lock().unwrap()[0].args.clone();
            let wired = args
                .windows(2)
                .any(|a| a[0] == "--tool-proxy" && a[1] == sock);
            assert!(s.proxy.grants[&aid].bound.contains_key("kb.docs"));
            let state = s.snapshot();
            let big = oversized(&r);
            s.runtime.set_state(aid, abi::AgentState::Running);
            let output = if controlled {
                "ordinary-output".into()
            } else {
                ordinary_frame(&args, aid, "ordinary-output")
            };
            s.runtime.log_texts.lock().unwrap().insert(aid, output);
            let large = matches!(call(&mut s, 1, retry()), Resp::Workflow(_));
            if large {
                assert!(s.runtime.spawned.lock().unwrap()[1]
                    .args
                    .last()
                    .unwrap()
                    .contains("ordinary-output"));
            }
            if !large {
                assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
                assert_eq!(s.runtime.spawned.lock().unwrap().len(), 1);
            }
            fs::remove_file(big).unwrap();
            s.wal.compact(&state).unwrap();
            drop(s);
            let path = r.0.join("state.json");
            let mut old: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            old["workflows"]["items"]["live"]
                .as_object_mut()
                .unwrap()
                .remove("author")
                .unwrap();
            old["knowledge"]["contexts"] = json!([]);
            old["knowledge"]["live"] = json!({});
            fs::write(path, serde_json::to_vec(&old).unwrap()).unwrap();
            let mut s = r.open();
            assert!(s.proxy.grants[&aid].bound.is_empty());
            s.runtime.set_state(aid, abi::AgentState::Running);
            s.runtime
                .log_texts
                .lock()
                .unwrap()
                .insert(aid, "UNPROVEN".into());
            let legacy = matches!(call(&mut s, 1, retry()), Resp::Workflow(_));
            if legacy {
                assert!(!s.runtime.spawned.lock().unwrap()[0]
                    .args
                    .last()
                    .unwrap()
                    .contains("UNPROVEN"));
            } else {
                assert!(s.runtime.killed_trees.lock().unwrap().is_empty());
                assert!(s.runtime.spawned.lock().unwrap().is_empty());
            }
            checks.push((controlled, active, wired, large, legacy));
        }
    }
    eprintln!("controlled active proxy large legacy = {checks:?}");
    for (controlled, active, wired, large, legacy) in checks {
        assert_eq!(wired, controlled);
        assert_eq!(
            (large, legacy),
            (!(controlled || active), !(controlled || active))
        );
    }
}

// 真 worker 使用派发参数生成日志。模拟 agentd 追加到已有文件并先摘 proc 再唤醒 Wait。
fn ordinary_wait_handoff() {
    for key in [
        "RONGOS_FACTORY_CONTROLLED_KB",
        "RONGOS_MANAGED_KB",
        "RONGOS_FACTORY_SOCK",
        "RONGOS_TOOL_PROXY_SOCK",
    ] {
        std::env::remove_var(key);
    }
    let mut results = vec![];
    let mut previous = String::new();
    for (mode, restart) in [("retry", false), ("advance", true)] {
        let r = Rig::new();
        let svc = Arc::new(Mutex::new(r.open()));
        let mut s = svc.lock().unwrap();
        s.attach_watcher(&svc);
        let aid = create(&r, &mut s, "live");
        let spec = s.runtime.spawned.lock().unwrap()[0].clone();
        let dispatch = spec.labels["rongos.task"].clone();
        let socket = r.0.join("llm");
        let gw = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        gw.set_nonblocking(true).unwrap();
        let worker =
            PathBuf::from(std::env::var_os("KB_TEST_CHILD").unwrap()).with_file_name("worker");
        let child = Command::new(worker)
            .args(&spec.args)
            .env(abi::ENV_AID, aid.to_string())
            .env("RONGOS_GATEWAY_SOCK", &socket)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stream = accept_gateway(&gw);
        assert!(matches!(
            abi::read_msg::<abi::GatewayRequest>(&mut stream).unwrap(),
            abi::GatewayRequest::LlmStream { .. }
        ));
        let marker = format!("ordinary-output-{mode}");
        let answer = if restart {
            format!("TRUNCATED-CHAR{}{}", "字".repeat(4200), marker)
        } else {
            format!("TRUNCATED-LINE\n{}{}", "row\n".repeat(42), marker)
        };
        if !restart {
            abi::write_msg(
                &mut stream,
                &abi::GatewayResponse::LlmChunk {
                    text_delta: answer.clone(),
                    tool_calls_delta: vec![],
                },
            )
            .unwrap();
        }
        abi::write_msg(
            &mut stream,
            &abi::GatewayResponse::LlmDone {
                text: answer,
                input_tokens: 1,
                output_tokens: 2,
                tool_calls: vec![],
                cancelled: false,
            },
        )
        .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());
        let log = String::from_utf8(output.stdout).unwrap();
        assert!(log.contains(&marker));
        let appended = format!("OLD-PROCESS\n{previous}{log}");
        // MockRuntime 不自行截行，按 agentd 的 Logs(aid, 40) 构造实际可见的窗口。
        let lines: Vec<_> = appended.lines().collect();
        let appended = lines[lines.len().saturating_sub(40)..].join("\n") + "\n";
        s.runtime
            .log_texts
            .lock()
            .unwrap()
            .insert(aid, appended.clone());
        let path = s.proc_dir.join(aid.to_string());
        fs::remove_file(&path).unwrap();
        s.runtime.exit(aid, 0);
        drop(s);
        let wait_exit = |expected| {
            let start = std::time::Instant::now();
            loop {
                let exit = svc.lock().unwrap().workflows.get("live").unwrap().last_exit;
                if exit.is_some_and(|e| e.aid == expected) {
                    break;
                }
                assert!(start.elapsed() < Duration::from_secs(4));
                std::thread::yield_now();
            }
        };
        wait_exit(aid);
        let mut s = svc.lock().unwrap();
        if restart {
            *s = r.open();
            assert_eq!(s.workflows.get("live").unwrap().last_exit.unwrap().aid, aid);
            s.runtime
                .log_texts
                .lock()
                .unwrap()
                .insert(aid, appended.clone());
        }
        assert!(!path.exists());
        let snapshot = s.snapshot();
        let resp = call(&mut s, 1, if restart { advance() } else { retry() });
        assert!(matches!(resp, Resp::Workflow(_)), "{resp:?}");
        if !restart {
            // 解除下一次派发的等待线程。它只能在本轮检查释放锁后写回。
            s.runtime.exit(aid + 1, 0);
        }
        let prompt = s
            .runtime
            .spawned
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .args
            .last()
            .unwrap()
            .clone();
        let tail = prompt
            .split_once("输出尾部：\n")
            .map_or("", |(_, text)| text);
        assert!(!prompt.contains("OLD-PROCESS") && !prompt.contains("TRUNCATED-"));
        assert!(
            !prompt.contains(&dispatch)
                && !prompt.contains(&format!(
                    "ordinary-output-{}",
                    if restart { "retry" } else { "advance" }
                ))
        );
        assert!(tail.lines().count() <= 40 && tail.chars().count() <= 4000);
        results.push((
            mode,
            tail.matches(&marker).count(),
            tail.lines().count(),
            tail.chars().count(),
        ));
        for file in ["state.json", "state.wal.jsonl", "audit.jsonl"] {
            assert!(!fs::read_to_string(r.0.join(file))
                .unwrap_or_default()
                .contains(&marker));
        }
        if restart {
            // 同号旧进程、无证明、日志后又有写入、现有标签冲突，都不能回灌。
            let nonce = &spec.args.windows(2).find(|a| a[0] == "--handoff").unwrap()[1];
            for (candidate, wrong_label) in [
                (&previous, false),
                (&marker, false),
                (&log.replace(nonce, &dispatch), false),
                (
                    &log.replace("[rongos-handoff-v1] [1,", "[rongos-handoff-v1] [2,"),
                    false,
                ),
                (&format!("{appended}foreign-write\n"), false),
                (&appended, true),
            ] {
                s.wal.compact(&snapshot).unwrap();
                let mut restored = r.open();
                if wrong_label {
                    fs::write(&path, "label.rongos.task=other\n").unwrap();
                }
                restored
                    .runtime
                    .log_texts
                    .lock()
                    .unwrap()
                    .insert(aid, candidate.clone());
                assert!(matches!(call(&mut restored, 1, retry()), Resp::Workflow(_)));
                assert!(!restored.runtime.spawned.lock().unwrap()[0]
                    .args
                    .last()
                    .unwrap()
                    .contains("输出尾部"));
            }
        }
        drop(s);
        if !restart {
            wait_exit(aid + 1);
        }
        previous = log;
    }
    eprintln!("ordinary Wait (mode, markers, lines, chars)={results:?}");
    assert_eq!((results[0].1, results[1].1), (1, 1));
    assert_eq!(results[0].2, 40);
    assert_eq!(results[1].3, 4000);
}

fn exercise_worker(svc: &Arc<Mutex<Service>>, spec: &abi::AgentSpec, base: &Path, aid: u32) {
    use std::os::unix::net::UnixListener;
    let proxy = UnixListener::bind(base.join("proxy")).unwrap();
    let gw = UnixListener::bind(base.join("llm")).unwrap();
    let worker = PathBuf::from(std::env::var_os("KB_TEST_CHILD").unwrap()).with_file_name("worker");
    assert!(spec.args.iter().all(|a| a != "--handoff"));
    let child = Command::new(worker)
        .args(&spec.args)
        .env_remove("RONGOS_TOOL_PROXY_SOCK")
        .env(abi::ENV_AID, aid.to_string())
        .env("RONGOS_GATEWAY_SOCK", base.join("llm"))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    eprintln!(
        "worker pid={pid} os={} proxy={}",
        std::env::consts::OS,
        base.join("proxy").display()
    );
    let path = base.join("proc").join(aid.to_string());
    fs::write(
        &path,
        fs::read_to_string(&path)
            .unwrap()
            .replace("pid=41", &format!("pid={pid}")),
    )
    .unwrap();
    for turn in 0..2 {
        let accept = |listener: &UnixListener| {
            listener.set_nonblocking(true).unwrap();
            for _ in 0..400 {
                if let Ok((stream, _)) = listener.accept() {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return stream;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("worker request missing");
        };
        let mut client = accept(&proxy);
        let mut caller = factoryd::cred::peer_caller(&client).unwrap();
        if cfg!(target_os = "linux") {
            assert_eq!(caller.pid, Some(pid));
        } else {
            caller.pid = Some(pid);
        }
        let req: Req = abi::read_msg(&mut client).unwrap();
        assert!(matches!(
            (&req, turn),
            (Req::ToolProxy(ToolProxyRequest::ListTools { .. }), 0)
                | (Req::ToolProxy(ToolProxyRequest::Invoke { .. }), 1)
        ));
        eprintln!("peer pid={:?} turn={turn}", caller.pid);
        let response = factoryd::handle_uds_unlocked(svc, caller, req);
        abi::write_msg(&mut client, &response).unwrap();
        let mut stream = accept(&gw);
        let abi::GatewayRequest::LlmStream {
            messages, tools, ..
        } = abi::read_msg(&mut stream).unwrap()
        else {
            panic!()
        };
        assert!(serde_json::to_string(&tools).unwrap().contains("kb_search"));
        let tool_calls = if turn == 0 {
            vec![
                json!({"id":"1","name":"mcp_call","input":{"slot":"kb.docs","method":"kb_search","arguments":{"query":"needle"}}}),
            ]
        } else {
            assert!(serde_json::to_string(&messages)
                .unwrap()
                .contains("private-sentence"));
            abi::write_msg(
                &mut stream,
                &abi::GatewayResponse::LlmChunk {
                    text_delta: "STREAM-MARK".into(),
                    tool_calls_delta: vec![],
                },
            )
            .unwrap();
            vec![]
        };
        abi::write_msg(
            &mut stream,
            &abi::GatewayResponse::LlmDone {
                text: "ANSWER-MARK".into(),
                input_tokens: 1,
                output_tokens: 1,
                tool_calls,
                cancelled: false,
            },
        )
        .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("done steps=2"));
    for key in [
        "[rongos-handoff-v1]",
        "STREAM-MARK",
        "ANSWER-MARK",
        "guide",
        "needle",
        "private-sentence",
    ] {
        assert!(!text.contains(key), "logged {key}");
    }
}

fn accept_gateway(listener: &std::os::unix::net::UnixListener) -> std::os::unix::net::UnixStream {
    let start = std::time::Instant::now();
    let stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_secs(4) =>
            {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(e) => panic!("missing gateway request {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
}
