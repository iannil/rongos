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
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let auth = token
        .map(|token| format!("Authorization: Bearer {token}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (head, body) = response
        .split_once("\r\n\r\n")
        .unwrap_or((response.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body.to_string())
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
