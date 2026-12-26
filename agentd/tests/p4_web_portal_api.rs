//! P4 真实 HTTP Web 门户、强制 RBAC REST API 与历史校准定价集成测试

mod common;

use factory_core::roles::Stage;
use factory_core::runtime::LocalLibrongosClient;
use factory_core::workflow::{now_ms, WorkItem, WorkItemStatus};
use factoryd::FactoryService;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn http_call(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default(),
        payload.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_out)
}

/// 最小真实 Portal Bundle 夹具：启用后 daemon 从 bundle 的 web 资源提供 GET / 页面。
fn write_portal_fixture(root: &std::path::Path, html: &str) -> (std::path::PathBuf, String) {
    use factoryd::rongos_app::{AppPaths, AppRecord, AppRegistry, Bundle};
    let app_id = "org.example.portal";
    let version = "1.0.0";
    let paths = AppPaths::for_id(root, app_id).unwrap();
    let bundle = paths.bundle.clone();
    let contents = bundle.join("Contents");
    std::fs::create_dir_all(contents.join("MacOS")).unwrap();
    std::fs::create_dir_all(contents.join("Resources")).unwrap();
    let executable = contents.join("MacOS/server");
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
<key>RongOSMainExecutable</key><string>Contents/MacOS/server</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSWebResources</key><array><string>Contents/Resources/index.html</string></array>
</dict></plist>"#
        ),
    )
    .unwrap();
    let opened = Bundle::open(&bundle).unwrap();
    let digest = opened.content_digest().unwrap();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    std::fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let mut registry = AppRegistry::default();
    registry
        .register(AppRecord {
            app_id: app_id.into(),
            bundle_path: paths.bundle,
            version: version.into(),
            architecture: arch.into(),
            enabled: true,
            service_state: "running".into(),
            digest,
            signature_status: "unsigned".into(),
            installed_at: 0,
            updated_at: 0,
            data_path: paths.data,
            config_path: paths.config,
            cache_path: paths.cache,
            log_path: paths.log,
            runtime_path: paths.runtime,
        })
        .unwrap();
    registry.save_atomic(&registry_path).unwrap();
    (registry_path, format!("{app_id}@{version}:"))
}

/// GET 请求的完整响应：状态码、响应头（含状态行）与正文。
fn http_get_headers(port: u16, path: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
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

#[test]
fn p4_real_http_web_portal_rbac_and_calibrated_pricing() {
    let dir = std::env::temp_dir().join(format!("rongos-p4-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let portal_html = "<!doctype html><html><head><title>RongOS 软件工厂</title></head><body>p4 portal fixture</body></html>";
    let (registry_path, version_prefix) = write_portal_fixture(&dir, portal_html);

    let fake_ledger = dir.join("ledger.json");
    std::fs::write(&fake_ledger, r#"{"accounts":{},"space_tokens":{"dept-web":99999}}"#).unwrap();

    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    svc.app_registry_path = registry_path;
    let reload = svc
        .reload_enabled_apps()
        .expect("加载 Portal fixture Bundle");
    assert_eq!(reload.loaded_apps, vec!["org.example.portal".to_string()]);
    svc.gateway_ledger_path = fake_ledger;
    std::env::set_var("RONGOS_SOCK", dir.join("agentd.sock"));
    std::env::set_var("RONGOS_RUNTIME_STATE", dir.join("runtime.json"));
    common::boot_server(&dir);
    let meter = gateway::usage::LocalGateway::start(&dir, ["dept-web".to_owned()].into()).unwrap();
    meter.register(1, "dept-web", 100_000).unwrap();
    meter.debit(1, 40_000).unwrap();
    meter.unregister(1).unwrap();
    svc.use_local_gateway(&meter);
    svc.tokens = factoryd::auth::TokenStore::from_entries(vec![
        (
            factory_toolbus::sha256::sha256_hex(b"admin-token"),
            "tester".into(),
            factory_core::governance::ActorRole::Admin,
        ),
        (
            factory_toolbus::sha256::sha256_hex(b"dev-token"),
            "tester".into(),
            factory_core::governance::ActorRole::Developer,
        ),
        (
            factory_toolbus::sha256::sha256_hex(b"user-token"),
            "tester".into(),
            factory_core::governance::ActorRole::EndUser,
        ),
    ])
    .unwrap();
    // 预置 1 条带真实时间戳的历史已完成工单，验证 avg_lead_time_ms 与历史定价校准
    let t0 = now_ms().saturating_sub(5000);
    svc.workflows
        .create(WorkItem {
            id: "wf-hist-1".into(),
            space_id: "dept-web".into(),
            title: "历史已完成工单".into(),
            description: "用于校准".into(),
            workspace: "/tmp/ws".into(),
            line: "main".into(),
            current_stage: Stage::OpsMaintain,
            status: WorkItemStatus::Completed,
            author: String::new(),
            created_at_ms: t0,
            completed_at_ms: Some(t0 + 5000),
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        })
        .unwrap();

    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let shared = Arc::new(Mutex::new(svc));
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), shared).expect("HTTP 门户应启动");
    std::thread::sleep(Duration::from_millis(50));

    // 1. GET / 返回已启用 Portal Bundle 的真实页面 HTML 与版本头（未安装为 404）
    let (st, headers, html) = http_get_headers(port, "/");
    assert_eq!(st, 200);
    assert!(html.contains("RongOS 软件工厂"), "应返回门户 HTML");
    assert_eq!(html, portal_html);
    let version_header = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("X-Rongos-Portal-Version")
                .then(|| value.trim().to_string())
        })
        .expect("应返回 Portal 版本头");
    assert!(version_header.starts_with(&version_prefix), "{version_header}");
    assert_eq!(version_header.len(), version_prefix.len() + 16);
    let (alias_st, _, alias_html) = http_get_headers(port, "/index.html");
    assert_eq!((alias_st, alias_html.as_str()), (200, portal_html));

    // 2. POST /api/v1/spaces：Developer 越权返回 403 Forbidden
    let space_json = r#"{"id":"dept-web","name":"Web部门","parent_id":null,"kind":"department","quota":{"cpu_ms":0,"mem_bytes":0,"wall_ms":0,"tokens":100000,"pids_max":0,"disk_bytes":0},"shared_assets":[],"allowed_slots":[]}"#;
    let (st_anon, _) = http_call(port, "POST", "/api/v1/spaces", None, Some(space_json));
    assert_eq!(st_anon, 401, "无令牌必须返回 401");
    let (st_deny, _) = http_call(port, "POST", "/api/v1/spaces", Some("dev-token"), Some(space_json));
    assert_eq!(st_deny, 403, "Developer 越权建空间必须返回 403");

    // Admin 创建空间成功，GET /api/v1/spaces 可查到（05.2 起非 Admin 的目录读
    // 按成员可见域过滤，无成员关系的 EndUser 查不到，故用 Admin 验证可查）
    let (st_ok, _) = http_call(port, "POST", "/api/v1/spaces", Some("admin-token"), Some(space_json));
    assert_eq!(st_ok, 200);
    let (st_ls, ls_body) = http_call(port, "GET", "/api/v1/spaces", Some("admin-token"), None);
    assert_eq!(st_ls, 200);
    assert!(ls_body.contains("dept-web"));

    // 3. POST /api/v1/price：验证历史账本校准生效（100k 基准与 40k 历史混合 = 70k）
    let price_req = r#"{"complexity":"medium","line":"main","reusable_assets":0,"unit_price_per_1k_tokens_cny":0.002}"#;
    let (st_user, user_body) = http_call(port, "POST", "/api/v1/price", Some("user-token"), Some(price_req));
    assert_eq!(st_user, 200);
    let user: serde_json::Value = serde_json::from_str(&user_body).unwrap();
    assert_eq!(user["Pricing"]["calibrated_from_history"], false);
    assert_eq!(user["Pricing"]["history_sample_count"], 0);
    // Only a caller who can see the project may use its metered history.
    let (st_pr, pr_body) = http_call(port, "POST", "/api/v1/price", Some("admin-token"), Some(price_req));
    assert_eq!(st_pr, 200);
    let pr: serde_json::Value = serde_json::from_str(&pr_body).unwrap();
    assert_eq!(pr["Pricing"]["calibrated_from_history"], serde_json::json!(true));
    assert_eq!(pr["Pricing"]["history_sample_count"], serde_json::json!(1));
    assert_eq!(pr["Pricing"]["estimated_tokens"], serde_json::json!(70_000));

    // 4. GET /api/v1/efficiency 与 GET /metrics 校验真实平均交付周期与空间 Token。
    // 05.3 起非 Admin 的绩效/计量按成员可见域过滤（本用例未配置成员关系，非 Admin 可见域为空），
    // 故全量聚合校验改用 Admin 令牌；user-token 的空目录断言见下。
    let (st_ef, ef_body) = http_call(port, "GET", "/api/v1/efficiency", Some("admin-token"), None);
    assert_eq!(st_ef, 200);
    let ef: serde_json::Value = serde_json::from_str(&ef_body).unwrap();
    assert_eq!(ef["Efficiency"]["avg_lead_time_ms"], serde_json::json!(5000));
    assert_eq!(ef["Efficiency"]["tokens_by_space"]["dept-web"], serde_json::json!(40000));

    let (st_m, metrics) = http_call(port, "GET", "/metrics", Some("admin-token"), None);
    assert_eq!(st_m, 200);
    assert!(metrics.contains("rongos_factory_avg_lead_time_ms 5000"));
    assert!(metrics.contains("rongos_factory_space_tokens_total{space=\"dept-web\"} 40000"));

    // 5. 05.3：EndUser（user-token，无成员关系）读空间目录仍可达但按可见域过滤为空列表
    let (st_uf, uf_body) = http_call(port, "GET", "/api/v1/spaces", Some("user-token"), None);
    assert_eq!(
        (st_uf, serde_json::from_str::<serde_json::Value>(&uf_body).unwrap()["Spaces"].clone()),
        (200, serde_json::json!([]))
    );

    // 6. 05.3：GET /api/v1/countersigns 路由可达，尚未会签时为空台账
    let (st_cs, cs_body) = http_call(port, "GET", "/api/v1/countersigns", Some("admin-token"), None);
    assert_eq!(
        (st_cs, serde_json::from_str::<serde_json::Value>(&cs_body).unwrap()["Countersigns"].clone()),
        (200, serde_json::json!([]))
    );

    let _ = std::fs::remove_dir_all(&dir);
}
