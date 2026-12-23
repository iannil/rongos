//! P4 真实 HTTP Web 门户、强制 RBAC REST API 与历史校准定价集成测试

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

#[test]
fn p4_real_http_web_portal_rbac_and_calibrated_pricing() {
    let dir = std::env::temp_dir().join(format!("rongos-p4-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let fake_ledger = dir.join("ledger.json");
    std::fs::write(&fake_ledger, r#"{"accounts":{},"space_tokens":{"dept-web":40000}}"#).unwrap();

    let mut svc = FactoryService::new(
        LocalLibrongosClient,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.clone(),
    )
    .expect("测试目录状态可加载");
    svc.gateway_ledger_path = fake_ledger;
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

    // 1. GET / 返回真实 Web 门户 HTML
    let (st, html) = http_call(port, "GET", "/", None, None);
    assert_eq!(st, 200);
    assert!(html.contains("RongOS 软件工厂"), "应返回门户 HTML");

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
    let (st_pr, pr_body) = http_call(port, "POST", "/api/v1/price", Some("user-token"), Some(price_req));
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
