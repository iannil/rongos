//! 14.1 Portal 受控资源：GET / 只从已启用 Portal Bundle 的 web 资源读取页面；
//! 未安装/禁用返回 404，停用后 REST API、/healthz 与 CLI 仍可用。

use factory_core::governance::ActorRole;
use factory_core::runtime::MockRuntimeClient;
use factoryd::auth::TokenStore;
use factoryd::FactoryService;
use rongos_app::{AppPaths, AppRecord, AppRegistry, Bundle};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

const PORTAL_HTML: &str =
    "<!doctype html><html><head><title>RongOS 软件工厂</title></head><body>fixture portal v1</body></html>";

type TestService = FactoryService<MockRuntimeClient>;

fn temp_root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "rongos-portal-page-{}-{nonce}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn write_portal_bundle(root: &Path, app_id: &str, version: &str, html: &str) -> (PathBuf, String) {
    let paths = AppPaths::for_id(root, app_id).unwrap();
    let bundle = paths.bundle.clone();
    let contents = bundle.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).unwrap();
    std::fs::create_dir_all(contents.join("Resources")).unwrap();
    let executable = contents.join("MacOS/portal");
    std::fs::write(&executable, b"#!/bin/sh\nexit 0\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = std::fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o755);
        std::fs::set_permissions(&executable, permissions).unwrap();
    }
    std::fs::write(contents.join("Resources/index.html"), html).unwrap();
    let arch = std::env::consts::ARCH;
    std::fs::write(
        contents.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{app_id}</string>
<key>CFBundleName</key><string>Portal</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>{arch}</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/portal</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSWebResources</key><array><string>Contents/Resources/index.html</string></array>
</dict></plist>"#
        ),
    )
    .unwrap();
    let opened = Bundle::open(&bundle).unwrap();
    let digest = opened.content_digest().unwrap();
    (bundle, digest)
}

fn save_registry(
    registry_path: &Path,
    root: &Path,
    app_id: &str,
    version: &str,
    digest: &str,
    enabled: bool,
) {
    let paths = AppPaths::for_id(root, app_id).unwrap();
    let mut registry = AppRegistry::default();
    registry
        .register(AppRecord {
            app_id: app_id.into(),
            bundle_path: paths.bundle,
            version: version.into(),
            architecture: std::env::consts::ARCH.into(),
            enabled,
            service_state: if enabled { "running" } else { "stopped" }.into(),
            digest: digest.into(),
            signature_status: "unsigned".into(),
            installed_at: 1,
            updated_at: 1,
            data_path: paths.data,
            config_path: paths.config,
            cache_path: paths.cache,
            log_path: paths.log,
            runtime_path: paths.runtime,
        })
        .unwrap();
    registry.save_atomic(registry_path).unwrap();
}

fn new_service(root: &Path, registry_path: &Path) -> TestService {
    let mut service = FactoryService::new(
        MockRuntimeClient::default(),
        root.join("factory.state.json"),
        root.join("tools.d"),
        root.join("shared"),
        root.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    service.app_registry_path = registry_path.to_path_buf();
    service.tokens = TokenStore::from_entries(vec![(
        factory_toolbus::sha256::sha256_hex(b"admin-token"),
        "tester".into(),
        ActorRole::Admin,
    )])
    .unwrap();
    use std::os::unix::fs::MetadataExt;
    let uid = std::fs::metadata(root).unwrap().uid();
    if uid != 0 {
        service.actors =
            factoryd::auth::ActorDirectory::from_entries(vec![(uid, "tester".into(), ActorRole::Admin)])
                .unwrap();
    }
    service
}

fn spawn_service(service: TestService) -> (u16, Arc<Mutex<TestService>>) {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let service = Arc::new(Mutex::new(service));
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), service.clone())
        .expect("HTTP 门户应启动");
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return (port, service);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("HTTP 门户未就绪");
}

fn http_request(port: u16, method: &str, path: &str, token: Option<&str>) -> (u16, String, String) {
    http_body(port, method, path, token, "")
}

fn http_body(port: u16, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let auth = token.map(|token| format!("Authorization: Bearer {token}\r\n")).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((response.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

#[test]
fn anonymous_portal_requests_release_service_lock() {
    let root = temp_root();
    let (port, _service) = spawn_service(new_service(&root, &root.join("registry.json")));
    let admin = Some("admin-token");
    assert_eq!(http_request(port, "GET", "/api/v1/models/status", None).0, 401);
    for path in ["efficiency", "req-specialists"] {
        assert_eq!(http_request(port, "GET", &format!("/api/v1/{path}"), admin).0, 200);
    }
    for (method, path) in [
        ("GET", "req-specialists"),
        ("POST", "compliance/desensitize"),
        ("POST", "models/use"),
        ("POST", "models/upstream"),
        ("POST", "models/route"),
    ] {
        assert_eq!(http_request(port, method, &format!("/api/v1/{path}"), None).0, 401, "{path}");
        assert_eq!(http_request(port, "GET", "/api/v1/efficiency", admin).0, 200);
    }
    std::fs::remove_dir_all(root).unwrap();
}

fn portal_version(headers: &str) -> String {
    headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("X-Rongos-Portal-Version")
                .then(|| value.trim().to_string())
        })
        .expect("应返回 X-Rongos-Portal-Version 头")
}

fn expected_version(app_id: &str, version: &str, digest: &str) -> String {
    format!("{app_id}@{version}:{}", &digest[..16])
}

fn start_uds(service: Arc<Mutex<TestService>>, socket: PathBuf) {
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let Some(caller) = factoryd::cred::peer_caller(&stream) else {
                continue;
            };
            let Ok(request) = abi::read_msg::<factoryd::FactoryRequest>(&mut stream) else {
                continue;
            };
            let response = factoryd::handle_uds_unlocked(&service, caller, request);
            let _ = abi::write_msg(&mut stream, &response);
        }
    });
}

fn run_factoryctl(socket: &Path, args: &[&str]) -> serde_json::Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_factoryctl"))
        .args(["--jsonl"])
        .args(args)
        .env("RONGOS_FACTORY_SOCK", socket)
        .output()
        .expect("运行 factoryctl");
    assert!(
        output.status.success(),
        "factoryctl {args:?} 失败: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(stdout.trim()).expect("factoryctl 输出应为 JSON")
}

#[test]
fn portal_page_serves_enabled_bundle_and_keeps_version_across_reconnects() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    std::fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let (_bundle, digest) = write_portal_bundle(&root, "org.rongos.portal", "1.0.0", PORTAL_HTML);
    save_registry(&registry_path, &root, "org.rongos.portal", "1.0.0", &digest, true);
    let mut service = new_service(&root, &registry_path);
    let report = service.reload_enabled_apps().unwrap();
    assert_eq!(report.loaded_apps, vec!["org.rongos.portal".to_string()]);
    assert!(service.portal_page().is_some(), "启用 Portal 后应有页面快照");

    let html_digest = factory_toolbus::sha256::sha256_hex(PORTAL_HTML.as_bytes());
    let expected = expected_version("org.rongos.portal", "1.0.0", &html_digest);
    let (port, _service) = spawn_service(service);

    for _ in 0..3 {
        let (status, headers, body) = http_request(port, "GET", "/", None);
        assert_eq!(status, 200);
        assert_eq!(body, PORTAL_HTML);
        assert_eq!(portal_version(&headers), expected);
    }
    let (status, headers, body) = http_request(port, "GET", "/index.html", None);
    assert_eq!(status, 200);
    assert_eq!(body, PORTAL_HTML);
    assert_eq!(portal_version(&headers), expected);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn disabling_portal_hides_page_but_keeps_system_healthy_and_reenable_restores_version() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    std::fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let (_bundle, digest) = write_portal_bundle(&root, "org.rongos.portal", "1.0.0", PORTAL_HTML);
    save_registry(&registry_path, &root, "org.rongos.portal", "1.0.0", &digest, true);
    let mut service = new_service(&root, &registry_path);
    service.reload_enabled_apps().unwrap();
    let html_digest = factory_toolbus::sha256::sha256_hex(PORTAL_HTML.as_bytes());
    let expected = expected_version("org.rongos.portal", "1.0.0", &html_digest);

    let (port, shared) = spawn_service(service);
    let (status, headers, body) = http_request(port, "GET", "/", None);
    assert_eq!((status, body.as_str()), (200, PORTAL_HTML));
    assert_eq!(portal_version(&headers), expected);

    let socket = PathBuf::from(format!(
        "/tmp/rongos-pp-{}-{}.sock",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&socket);
    start_uds(shared.clone(), socket.clone());
    for _ in 0..100 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // 停用 Portal：注册表 enabled=false → reload 成功，页面快照清空
    save_registry(&registry_path, &root, "org.rongos.portal", "1.0.0", &digest, false);
    let report = shared.lock().unwrap().reload_enabled_apps().unwrap();
    assert!(report.loaded_apps.is_empty());
    assert!(shared.lock().unwrap().portal_page().is_none());

    let (status, headers, body) = http_request(port, "GET", "/", None);
    assert_eq!(status, 404, "停用后 GET / 必须 404: {body}");
    assert!(!headers.contains("X-Rongos-Role"));
    assert!(!headers.contains("X-Rongos-Actor"));
    assert!(!body.contains("X-Rongos-Role") && !body.contains("localStorage"));
    let (status, _, _) = http_request(port, "GET", "/index.html", None);
    assert_eq!(status, 404);
    let (status, _, _) = http_request(port, "GET", "/", Some("bogus-token"));
    assert_eq!(status, 404, "无效令牌也不触发 401/403");

    // 停用后系统仍健康：/healthz、REST API 与 CLI 查询照旧
    let (status, _, body) = http_request(port, "GET", "/healthz", None);
    assert_eq!((status, body.as_str()), (200, "ok\n"));
    let (status, _, body) = http_request(port, "GET", "/api/v1/workflows", Some("admin-token"));
    assert_eq!(status, 200, "workflows API 仍可用: {body}");
    assert!(body.contains("Workflows"));
    let resources = run_factoryctl(&socket, &["app", "resources"]);
    assert_eq!(resources["AppResources"], serde_json::json!([]));
    let workflows = run_factoryctl(&socket, &["workflow", "ls"]);
    assert_eq!(workflows["Workflows"], serde_json::json!([]));

    // 重新启用：页面恢复且版本摘要与首次一致
    save_registry(&registry_path, &root, "org.rongos.portal", "1.0.0", &digest, true);
    let report = shared.lock().unwrap().reload_enabled_apps().unwrap();
    assert_eq!(report.loaded_apps, vec!["org.rongos.portal".to_string()]);
    let (status, headers, body) = http_request(port, "GET", "/", None);
    assert_eq!((status, body.as_str()), (200, PORTAL_HTML));
    assert_eq!(portal_version(&headers), expected);
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn symlinked_web_resource_fails_reload_and_keeps_previous_portal_page() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    std::fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let (_bundle, digest) = write_portal_bundle(&root, "org.rongos.portal", "1.0.0", PORTAL_HTML);
    save_registry(&registry_path, &root, "org.rongos.portal", "1.0.0", &digest, true);
    let mut service = new_service(&root, &registry_path);
    service.reload_enabled_apps().unwrap();
    let html_digest = factory_toolbus::sha256::sha256_hex(PORTAL_HTML.as_bytes());
    let expected = expected_version("org.rongos.portal", "1.0.0", &html_digest);
    let (port, shared) = spawn_service(service);

    let outside = root.join("outside.html");
    std::fs::write(&outside, b"outside page").unwrap();
    let web = root.join("Applications/org.rongos.portal.app/Contents/Resources/index.html");
    std::fs::remove_file(&web).unwrap();
    std::os::unix::fs::symlink(&outside, &web).unwrap();

    let error = shared
        .lock()
        .unwrap()
        .reload_enabled_apps()
        .unwrap_err()
        .to_string();
    assert!(error.contains("web resource must not be a symlink"), "{error}");
    assert!(error.contains("Contents/Resources/index.html"), "{error}");

    // fail-closed：失败 reload 保留旧页面快照
    let (status, headers, body) = http_request(port, "GET", "/", None);
    assert_eq!((status, body.as_str()), (200, PORTAL_HTML));
    assert_eq!(portal_version(&headers), expected);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn uninstalled_portal_returns_404_without_token_or_identity_headers() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    let mut service = new_service(&root, &registry_path);
    let report = service.reload_enabled_apps().unwrap();
    assert!(report.loaded_apps.is_empty());
    let (port, _shared) = spawn_service(service);

    for token in [None, Some("bogus-token")] {
        let (status, headers, body) = http_request(port, "GET", "/", token);
        assert_eq!(status, 404, "未安装 Portal 应免令牌 404: {headers}\n{body}");
        assert!(!headers.contains("X-Rongos-Role"));
        assert!(!headers.contains("X-Rongos-Actor"));
        assert!(!body.contains("localStorage"));
        let (status, _, _) = http_request(port, "GET", "/index.html", token);
        assert_eq!(status, 404);
    }
    let (status, _, body) = http_request(port, "GET", "/healthz", None);
    assert_eq!((status, body.as_str()), (200, "ok\n"));
    let _ = std::fs::remove_dir_all(&root);
}

#[path = "common/operations.rs"]
mod operations_fixture;

#[test]
fn operations_http_and_cli_share_scoped_dispatch() {
    let dir = temp_root();
    let mut s = new_service(&dir, &dir.join("registry.json"));
    let [mut a, _] = operations_fixture::seed_operations(&mut s);
    s.tokens = TokenStore::from_entries(vec![
        (factory_toolbus::sha256::sha256_hex(b"admin-token"), "tester".into(), ActorRole::Admin),
        (factory_toolbus::sha256::sha256_hex(b"empty-token"), "empty".into(), ActorRole::EndUser),
    ])
    .unwrap();
    let (port, shared) = spawn_service(s);
    let path = "/api/v1/operations";
    let admin = Some("admin-token");
    assert_eq!(http_request(port, "GET", path, None).0, 401);
    let (status, _, body) = http_request(port, "GET", path, Some("empty-token"));
    assert_eq!(status, 200);
    assert!(!body.contains("proj-a"));
    let (status, _, body) = http_request(port, "GET", path, admin);
    assert_eq!(status, 200);
    assert!(body.contains("proj-a") && body.contains("proj-b"));
    let socket = PathBuf::from(format!(
        "/tmp/ops-{}-{}.sock",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    start_uds(shared, socket.clone());
    a["revision"] = 2.into();
    a["actual_tokens"] = u64::MAX.into();
    run_factoryctl(&socket, &["operations", "record", "--json", &a.to_string()]);
    run_factoryctl(
        &socket,
        &["operations", "resolve", "--json", r#"{"event_id":"b","revision":1,"outcome":"planned"}"#],
    );
    let v = run_factoryctl(&socket, &["operations", "report"]);
    assert_eq!(v["Operations"]["report"]["samples"], 2);
    let (status, _, body) =
        http_body(port, "POST", "/api/v1/operations/query", admin, r#"{"project":"proj-a"}"#);
    assert_eq!(status, 200);
    assert!(!body.contains("proj-b"));
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["Operations"]["events"][0]["reading"]["actual_tokens"], u64::MAX.to_string());
    std::fs::remove_file(socket).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn restricted_http_sources_hide_other_projects_and_invalid_tokens_do_not_block() {
    use factory_core::membership::{MembershipRecord, Term};
    use operations_fixture::{commit_after, input, record, root, seed_operations};
    let dir = temp_root();
    let mut service = new_service(&dir, &dir.join("registry.json"));
    seed_operations(&mut service);
    service
        .memberships
        .add_membership(
            &service.spaces,
            MembershipRecord {
                principal: "ops".into(),
                organization: "alpha".into(),
                space: "proj-a".into(),
                post: "ops".into(),
                term: Term { not_before: 0, not_after: None },
                policy_version: 1,
            },
        )
        .unwrap();
    service.tokens = TokenStore::from_entries(vec![(
        factory_toolbus::sha256::sha256_hex(b"ops-token"),
        "ops".into(),
        ActorRole::OpsEngineer,
    )])
    .unwrap();
    commit_after(&mut service, "a", "c", Some("b"));
    let (port, shared) = spawn_service(service);
    let request =
        |token| http_body(port, "POST", "/api/v1/operations/query", Some(token), r#"{"event_id":"c"}"#);
    assert_eq!(request("invalid").0, 401);
    let (status, _, body) = request("ops-token");
    assert_eq!(status, 200);
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    let missing = &data["Operations"]["live"]["missing_events"][0];
    assert_eq!(missing["event_id"], "c");
    assert!(missing["causal_id"].is_null());
    root(&mut shared.lock().unwrap(), record(&input("c", true)));
    let (status, _, body) = request("ops-token");
    assert_eq!(status, 200);
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    for key in ["events", "history"] {
        let source = &data["Operations"][key][0]["source"];
        assert_eq!(source["event"]["event_id"], "c");
        assert!(source.get("seq").is_none());
        assert!(source["event"]["causal_id"].is_null());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn feedback_cli_traces_a_proposal_over_the_peer_authenticated_socket() {
    let dir = temp_root();
    let mut s = new_service(&dir, &dir.join("registry.json"));
    operations_fixture::seed_operations(&mut s);
    operations_fixture::commit(&mut s, "a", "c");
    let failed = operations_fixture::input("c", false);
    let mut next = s.templates.get("line-a", "1.0.0").unwrap().clone();
    next.version = "2.0.0".into();
    next.nodes[0].requires_approval = true;
    let proposal = serde_json::json!({"proposal_id":"change","baseline_version":"1.0.0","next":next,
        "reason":"切换工具后加入复核","before":[{"event_id":"a","revision":1}],
        "after":[{"event_id":"c","revision":1}]});
    let socket = PathBuf::from(format!(
        "/tmp/feedback-{}-{}.sock",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    start_uds(Arc::new(Mutex::new(s)), socket.clone());
    run_factoryctl(&socket, &["operations", "record", "--json", &failed.to_string()]);
    run_factoryctl(&socket, &["operations", "propose", "--json", &proposal.to_string()]);
    let response = run_factoryctl(&socket, &["operations", "trace", "--json", r#"{"event":"c"}"#]);
    assert_eq!(response["Feedback"]["proposals"][0]["input"], proposal);
    let scoped = run_factoryctl(&socket, &[
        "operations", "trace", "--json",
        r#"{"proposal":{"organization":"alpha","project_id":"proj-a","space_id":"proj-a","proposal_id":"change"}}"#,
    ]);
    assert_eq!(scoped, response);
    std::fs::remove_file(socket).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn operations_bad_queries_authenticate_once_and_release_lock() {
    let dir = temp_root();
    let (port, shared) = spawn_service(new_service(&dir, &dir.join("registry.json")));
    let path = "/api/v1/operations/query";
    let failures =
        || shared.lock().unwrap().audits.iter().filter(|a| !a.allowed && a.target == "http:auth").count();
    for body in ["{", r#"{"unknown":true}"#] {
        let before = failures();
        assert_eq!(http_body(port, "POST", path, None, body).0, 401);
        assert_eq!(http_body(port, "POST", path, Some("invalid"), body).0, 401);
        assert_eq!(http_body(port, "POST", path, Some("admin-token"), body).0, 400);
        assert_eq!(failures(), before + 2);
        assert_eq!(http_body(port, "POST", path, Some("admin-token"), "{}").0, 200);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn backtest_http_ranges_only_include_fresh_pairs() {
    use operations_fixture::{commit, input, record, root, seed_operations};
    let dir = temp_root();
    let mut s = new_service(&dir, &dir.join("registry.json"));
    seed_operations(&mut s);
    let now = factory_core::workflow::now_ms();
    for (id, age, estimate) in
        [("first", 5000, 2), ("last", 3000, u64::MAX), ("expired", 90000000, 1), ("unpaired", 1000, 0)]
    {
        commit(&mut s, "a", id);
        let mut row = input(id, true);
        row["line"] = "test".into();
        row["occurred_ms"] = (now - age).into();
        row["sampled_ms"] = (now - age).into();
        row["estimated_tokens"] = estimate.into();
        if id == "unpaired" {
            row["actual_tokens"] = serde_json::Value::Null;
        }
        let result = root(&mut s, record(&row));
        assert!(matches!(result, factoryd::FactoryResponse::Ok), "{result:?}");
    }
    let (port, _shared) = spawn_service(s);
    let (status, _, body) = http_request(port, "GET", "/api/v1/operations", Some("admin-token"));
    assert_eq!(status, 200);
    let data: serde_json::Value = serde_json::from_str(&body).unwrap();
    let layer = data["Operations"]["report"]["backtests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["line"] == "test")
        .unwrap();
    assert_eq!(layer["pairs"], 2);
    assert_eq!(layer["samples"], 4);
    assert_eq!(layer["calibrated"], false);
    assert_eq!(layer["observed_ms"], serde_json::json!([now - 5000, now - 3000]));
    assert_eq!(layer["estimated_range"], serde_json::json!([2, u64::MAX.to_string()]));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ticket_http_accepts_only_the_authenticated_submitter_and_cli_shares_history() {
    let dir = temp_root();
    let mut s = new_service(&dir, &dir.join("registry.json"));
    let path = dir.join("memberships.toml");
    std::fs::write(&path, r#"[[organization]]
id="org"
departments=["dept"]
[[membership]]
organization="org"
space="proj"
principal="alice"
post="user"
not_before=0
policy_version=1
[[membership]]
organization="org"
space="proj"
principal="bob"
post="user"
not_before=0
policy_version=1
"#).unwrap();
    for who in ["alice", "bob"] {
        s.tokens.insert(who, who.into(), ActorRole::EndUser).unwrap();
    }
    let (port, shared) = spawn_service(s.with_memberships(&path).unwrap());
    let socket = PathBuf::from(format!("/tmp/tk-{}-{}.sock", std::process::id(), NEXT_ID.fetch_add(1, Ordering::Relaxed)));
    start_uds(shared.clone(), socket.clone());
    let cli = |args: &[&str]| run_factoryctl(&socket,args);
    cli(&["space","create","department","dept","D","-","0"]);
    cli(&["space","create","project","proj","P","dept","0"]);
    let post = |who, action, body| http_body(port, "POST", &format!("/api/v1/tickets/{action}"), who, body);
    let id = r#"{"id":"a"}"#;
    assert_eq!(post(None,"close",id).0,401);
    assert_eq!(post(Some("alice"),"open",r#"{"id":"a","space_id":"proj","reporter":"bob","reporter_party":"end_user","title":"t","detail":"d"}"#).0,200);
    cli(&["ticket","resolve","a","fixed"]);
    assert_eq!(post(Some("bob"),"close",id).0,403);
    assert!(!shared.lock().unwrap().audits.last().unwrap().allowed);
    assert_eq!(post(Some("alice"),"reject",r#"{"id":"a","reason":"again"}"#).0,200);
    cli(&["ticket","resolve","a","fixed again"]);
    assert_eq!(post(Some("alice"),"close",id).0,200);
    let result = cli(&["ticket","history","a"]);
    assert_eq!(result["TicketHistory"]["ticket"]["status"],"closed");
    let view: serde_json::Value = serde_json::from_str(&post(Some("alice"),"history",id).2).unwrap();
    assert_eq!(result,view);
    std::fs::remove_file(socket).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
#[path = "common/workbench.rs"]
mod workbench;
