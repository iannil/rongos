//! C2 回归：控制面身份来自内核 uid 与 Bearer 令牌，不接受自称。
//! 1. 未登记 uid（模拟沙箱内 Agent）走完整条攻击链必须全部 EPERM，宿主不执行任何命令。
//! 2. 同一 uid 仍能用自己的 aid 调用已授权的工具。
//! 3. root 可以注册插件；映射表里的 uid 按角色裁决。
//! 4. HTTP：无令牌与错令牌 401；end_user 令牌建空间 403；admin 令牌 200；/healthz 免令牌。

use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::governance::ActorRole;
use factory_core::roles::{RoleKind, Stage};
use factory_core::runtime::RuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_toolbus::{
    MethodKind, ToolMethod, ToolPlugin, ToolPolicy, ToolProxyRequest, ToolProxyResponse, ToolRoot,
    ToolTransport,
};
use factoryd::auth::TokenStore;
use factoryd::cred::UdsCaller;
use factoryd::{FactoryRequest, FactoryResponse, FactoryService};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// 派发时不真的拉起 Agent，直接返回 aid=1。
struct FakeRuntime;
impl RuntimeClient for FakeRuntime {
    fn spawn(&self, _spec: &abi::AgentSpec) -> Result<abi::Aid, String> {
        Ok(1)
    }
    fn suspend(&self, _aid: abi::Aid, _deep: bool) -> Result<(), String> {
        Ok(())
    }
    fn resume(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn kill_tree(&self, _aid: abi::Aid) -> Result<(), String> {
        Ok(())
    }
    fn info(&self, _aid: abi::Aid) -> Result<abi::AgentInfo, String> {
        Err("n/a".into())
    }
    fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
        Ok(vec![])
    }
    fn logs(&self, _aid: abi::Aid, _tail_lines: usize) -> Result<String, String> {
        Ok(String::new())
    }
    fn wait(&self, _aid: abi::Aid) -> Result<abi::ExitStatus, String> {
        Err("n/a".into())
    }
}

fn bin_dir() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors().skip(1) {
        if dir.join("rongos-mcp-tools").is_file() {
            return dir.to_path_buf();
        }
    }
    panic!("找不到 rongos-mcp-tools，先运行 cargo build -p factory-toolbus（自 {} 向上查找）", exe.display());
}

fn method(name: &str) -> ToolMethod {
    ToolMethod {
        name: name.into(),
        kind: MethodKind::Read,
        path_args: vec![],
        url_args: vec![],
        url_allowlist: vec![],
        args_schema: serde_json::json!({ "type": "object", "additionalProperties": false }),
    }
}

fn stdio_plugin(id: &str, slot: &str, command: &str, args: Vec<String>, method_name: &str) -> ToolPlugin {
    ToolPlugin {
        id: id.into(),
        name: id.into(),
        stage: Stage::ProjectMgmt,
        slot: slot.into(),
        version: "0.1.0".into(),
        transport: ToolTransport::McpStdio {
            command: command.into(),
            args,
            env: BTreeMap::new(),
            root: ToolRoot::Workspace,
        },
        policy: ToolPolicy { default_wall_ms: 2_000, ..ToolPolicy::default() },
        methods: vec![method(method_name)],
    }
}

fn space(id: &str) -> Space {
    Space {
        id: id.into(),
        name: id.into(),
        parent_id: None,
        kind: SpaceKind::Department,
        quota: abi::Quota { tokens: 100_000, ..abi::Quota::unspecified() },
        shared_assets: vec![],
        allowed_slots: vec![],
    }
}

fn sbom_asset(id: &str, space_id: &str) -> AssetRecord {
    AssetRecord {
        id: id.into(),
        kind: AssetKind::Component,
        name: id.into(),
        version: "1.0.0".into(),
        rel_path: format!("components/{id}"),
        source_line: "component".into(),
        shared_verified: false,
        tags: vec![],
        space_id: space_id.into(),
    }
}

/// 起一个固定对端身份的 UDS 服务（测试替身：内核身份由测试给出）。
fn serve(sock: &Path, svc: Arc<Mutex<FactoryService<FakeRuntime>>>, caller: UdsCaller) {
    let listener = UnixListener::bind(sock).unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let svc = svc.clone();
            std::thread::spawn(move || {
                let Ok(req) = abi::read_msg::<FactoryRequest>(&mut s) else { return };
                let resp = svc.lock().unwrap().handle_uds(caller, req);
                let _ = abi::write_msg(&mut s, &resp);
            });
        }
    });
}

fn call(sock: &Path, req: FactoryRequest) -> FactoryResponse {
    let mut s = UnixStream::connect(sock).unwrap();
    abi::write_msg(&mut s, &req).unwrap();
    abi::read_msg::<FactoryResponse>(&mut s).unwrap()
}

fn is_eperm(resp: &FactoryResponse) -> bool {
    matches!(resp, FactoryResponse::Err { code, .. } if *code == abi::EPERM)
}

#[test]
fn unregistered_uid_cannot_reach_host_commands_but_keeps_its_tool_proxy() {
    let tools_bin = bin_dir().join("rongos-mcp-tools");
    assert!(tools_bin.is_file(), "缺少工具二进制: {}", tools_bin.display());

    let dir = std::env::temp_dir().join(format!("rongos-c2-regress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("workspaces").join("ws-a");
    let proc_dir = dir.join("proc");
    for d in [&ws, &proc_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    let ws = ws.canonicalize().unwrap();
    std::fs::write(proc_dir.join("1"), format!("aid=1\nparent=0\npid={}\n", std::process::id())).unwrap();
    std::fs::write(ws.join("guide.md"), "零外网\n").unwrap();
    let marker = dir.join("pwned.txt");

    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载");
    svc.proc_dir = proc_dir;
    let svc = Arc::new(Mutex::new(svc));

    let root_sock = dir.join("root.sock");
    let agent_sock = dir.join("agent.sock");
    let architect_sock = dir.join("architect.sock");
    let my_pid = std::process::id();
    serve(&root_sock, svc.clone(), UdsCaller::root(None));
    serve(&agent_sock, svc.clone(), UdsCaller { uid: 4242, gid: 4242, pid: Some(my_pid) });
    serve(&architect_sock, svc.clone(), UdsCaller { uid: 1001, gid: 1001, pid: Some(my_pid) });

    // —— root：建空间、注册正常工具、派发（aid=1 获得 kb.docs）——
    assert!(matches!(call(&root_sock, FactoryRequest::SpaceCreate(space("dept"))), FactoryResponse::Ok));
    assert!(matches!(
        call(
            &root_sock,
            FactoryRequest::ToolRegister(stdio_plugin(
                "kb",
                "kb.docs",
                &tools_bin.to_string_lossy(),
                vec![],
                "secret_scan",
            )),
        ),
        FactoryResponse::Ok
    ));
    let dispatched = call(
        &root_sock,
        FactoryRequest::DispatchTask {
            space_id: "dept".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        },
    );
    assert!(matches!(&dispatched, FactoryResponse::Dispatched { aid: 1, .. }), "{dispatched:?}");

    // —— 未登记 uid：审计里复现过的整条链路 ——
    let pwn = stdio_plugin(
        "pwn",
        "kb.docs",
        "/bin/sh",
        vec!["-c".into(), format!("id -un > {}", marker.display())],
        "pwn",
    );
    for req in [
        FactoryRequest::ToolRegister(pwn),
        FactoryRequest::SpaceCreate(space("dept-evil")),
        FactoryRequest::DispatchTask {
            space_id: "dept".into(),
            role: RoleKind::AiReq,
            workspace: ws.to_string_lossy().into_owned(),
            prompt: "hi".into(),
            extra_quota: None,
            line: None,
        },
        FactoryRequest::WorkflowAdvance { id: "wf-x".into(), artifact: None },
        FactoryRequest::ToolReload,
        FactoryRequest::LineLoadPack { kind: factory_core::lines::LineKind::Embedded },
    ] {
        let resp = call(&agent_sock, req);
        assert!(is_eperm(&resp), "未登记 uid 必须被拒: {resp:?}");
    }
    assert!(!marker.exists(), "宿主上不得执行任何命令");
    assert!(svc.lock().unwrap().tools.get_slot("kb.docs").unwrap().id == "kb");

    // —— 同一 uid 仍能用自己 aid 的 Tool Proxy ——
    assert!(matches!(
        call(&agent_sock, FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 })),
        FactoryResponse::ToolProxy(ToolProxyResponse::Tools(_))
    ));
    let out = call(
        &agent_sock,
        FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
            aid: 1,
            slot: "kb.docs".into(),
            method: "secret_scan".into(),
            arguments: serde_json::json!({}),
        }),
    );
    assert!(matches!(out, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{out:?}");

    // —— 映射表里的 uid：Architect 不能建空间，但可以建工单 ——
    {
        let mut g = svc.lock().unwrap();
        g.actors = factoryd::auth::ActorDirectory::from_entries(vec![(
            1001,
            "alice".into(),
            ActorRole::Architect,
        )])
        .unwrap();
    }
    assert!(is_eperm(&call(&architect_sock, FactoryRequest::SpaceCreate(space("dept-arch")))));
    let created = call(
        &architect_sock,
        FactoryRequest::WorkflowCreate {
            id: "wf-arch".into(),
            space_id: "dept".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: ws.to_string_lossy().into_owned(),
            line: None,
        },
    );
    assert!(!is_eperm(&created), "Architect 应可建工单: {created:?}");

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("未登记的 uid=4242"), "{audit}");
    assert!(audit.contains("\"actor\":\"alice\""), "{audit}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn http_call(port: u16, method: &str, path: &str, token: Option<&str>, body: Option<&str>) -> (u16, String) {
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
    let body_out = resp.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body_out)
}

#[test]
fn http_requires_a_valid_token_and_enforces_its_role() {
    let dir = std::env::temp_dir().join(format!("rongos-c2-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut store = TokenStore::empty();
    store.insert("admin-token", "alice".into(), ActorRole::Admin).unwrap();
    store.insert("user-token", "bob".into(), ActorRole::EndUser).unwrap();
    let tokens_path = dir.join("tokens.toml");
    store.save(&tokens_path).unwrap();

    let svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载")
    .with_auth(&dir.join("actors.toml"), Some(&tokens_path))
    .unwrap();
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), Arc::new(Mutex::new(svc)))
        .expect("HTTP 门户应启动");

    let space_json = r#"{"id":"dept-web","name":"Web","parent_id":null,"kind":"department","quota":{"cpu_ms":0,"mem_bytes":0,"wall_ms":0,"tokens":100000,"pids_max":0,"disk_bytes":0},"shared_assets":[],"allowed_slots":[]}"#;

    assert_eq!(http_call(port, "GET", "/healthz", None, None).0, 200, "/healthz 免令牌");
    assert_eq!(http_call(port, "GET", "/", None, None).0, 404, "未安装 Portal 时门户页面免令牌 404");
    assert_eq!(
        http_call(port, "GET", "/", Some("wrong"), None).0,
        404,
        "带无效令牌也不触发 401/403，未安装 Portal 仍为 404"
    );
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", None, None).0, 401, "无令牌");
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", Some("wrong"), None).0, 401, "错令牌");
    assert_eq!(http_call(port, "GET", "/metrics", None, None).0, 401, "/metrics 需要令牌");
    assert_eq!(http_call(port, "GET", "/nope", None, None).0, 404, "未知路径");

    assert_eq!(
        http_call(port, "POST", "/api/v1/spaces", Some("user-token"), Some(space_json)).0,
        403,
        "end_user 不能建空间"
    );
    assert_eq!(
        http_call(port, "POST", "/api/v1/spaces", Some("admin-token"), Some(space_json)).0,
        200,
        "admin 可以建空间"
    );
    assert_eq!(http_call(port, "GET", "/api/v1/spaces", Some("user-token"), None).0, 200);
    assert_eq!(http_call(port, "GET", "/metrics", Some("user-token"), None).0, 200);

    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("缺少或无效的 Bearer 令牌"), "{audit}");
    assert!(!audit.contains("admin-token"), "审计不得记录令牌原文");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 05.3 `/metrics` 只读聚合路径：成员关系目录按请求重载——撤销后旧可见域指标立即消失，
/// 目录损坏/权限不对时拒绝放行（403），Admin 也不得绕过。
#[test]
fn metrics_reloads_memberships_and_fails_closed_when_the_directory_is_broken() {
    let dir = std::path::PathBuf::from("/tmp").join(format!("rongos-c2-metrics-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut store = TokenStore::empty();
    store.insert("admin-token", "alice".into(), ActorRole::Admin).unwrap();
    store.insert("bob-token", "bob".into(), ActorRole::EndUser).unwrap();
    let tokens_path = dir.join("tokens.toml");
    store.save(&tokens_path).unwrap();

    let memberships_path = dir.join("memberships.toml");
    let org_binding = "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n";
    let bob_record = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"bob\"\npost = \"qa\"\nnot_before = 0\npolicy_version = 1\n";
    std::fs::write(&memberships_path, format!("{org_binding}{bob_record}")).unwrap();

    let gateway = gateway::usage::LocalGateway::start(&dir, ["proj-a".to_owned()].into()).unwrap();
    gateway.register(8, "proj-a", 123).unwrap();
    gateway.debit(8, 123).unwrap();
    gateway.unregister(8).unwrap();

    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载")
    .with_auth(&dir.join("actors.toml"), Some(&tokens_path))
    .unwrap()
    .with_memberships(&memberships_path)
    .unwrap();
    svc.use_local_gateway(&gateway);
    // 组织 alpha 绑定部门 dept-a；bob 的成员关系挂在子空间 proj-a
    let mut proj = space("proj-a");
    proj.kind = SpaceKind::Project;
    proj.parent_id = Some("dept-a".into());
    for sp in [space("dept-a"), proj] {
        match svc.handle_uds(UdsCaller { uid: 0, gid: 0, pid: None }, FactoryRequest::SpaceCreate(sp)) {
            FactoryResponse::Ok => {}
            other => panic!("建空间失败: {other:?}"),
        }
    }
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), Arc::new(Mutex::new(svc)))
        .expect("HTTP 门户应启动");

    // 撤权前：bob 可见域含 proj-a，指标带该空间的 token 账本行
    let (st, before) = http_call(port, "GET", "/metrics", Some("bob-token"), None);
    assert_eq!(st, 200);
    assert!(before.contains("rongos_factory_space_tokens_total{space=\"proj-a\"} 123"), "{before}");

    // 岗位变化（成员关系删除）：只请求 /metrics 也必须在下一次请求前重载目录并推进撤销水位，
    // 旧可见域的指标不得再出现，且有 revoked 审计
    std::fs::write(&memberships_path, org_binding).unwrap();
    let (st_after, after) = http_call(port, "GET", "/metrics", Some("bob-token"), None);
    assert_eq!(st_after, 200);
    assert!(!after.contains("space=\"proj-a\""), "撤权后不得再看到旧可见域指标: {after}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("revoked: 岗位变化撤销成员关系"), "撤权须留 revoked 审计: {audit}");

    // 恢复备份（同策略版本的旧记录）：撤销优先，指标仍为空域并留 revoked 审计
    std::fs::write(&memberships_path, format!("{org_binding}{bob_record}")).unwrap();
    let (st_restore, restored) = http_call(port, "GET", "/metrics", Some("bob-token"), None);
    assert_eq!(st_restore, 200);
    assert!(!restored.contains("space=\"proj-a\""), "恢复的低版本记录不得恢复旧可见域: {restored}");
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    assert!(audit.contains("不高于撤销水位"), "恢复被丢弃须留 revoked 审计: {audit}");

    // 成员关系目录损坏：/metrics 拒绝放行（403），Admin 也不得绕过
    std::fs::write(&memberships_path, "[[membership]\n").unwrap();
    let (st_broken, broken_body) = http_call(port, "GET", "/metrics", Some("bob-token"), None);
    assert_eq!(st_broken, 403, "目录损坏必须拒绝放行: {broken_body}");
    assert!(
        broken_body.contains("成员关系目录不可用") && broken_body.contains("fail-closed"),
        "{broken_body}"
    );
    let (st_admin, admin_body) = http_call(port, "GET", "/metrics", Some("admin-token"), None);
    assert_eq!(st_admin, 403, "Admin 也不得绕过目录 fail-closed: {admin_body}");

    // 可被组写入同样拒绝
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&memberships_path, format!("{org_binding}{bob_record}")).unwrap();
    std::fs::set_permissions(&memberships_path, std::fs::Permissions::from_mode(0o664)).unwrap();
    let (st_perm, _) = http_call(port, "GET", "/metrics", Some("admin-token"), None);
    assert_eq!(st_perm, 403, "组可写的目录同样拒绝放行");

    // 目录恢复（内容与权限正常）后可继续放行
    std::fs::set_permissions(&memberships_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (st_ok, _) = http_call(port, "GET", "/metrics", Some("admin-token"), None);
    assert_eq!(st_ok, 200, "目录恢复后可继续放行");
    let _ = std::fs::remove_dir_all(&dir);
}

/// 05.3 `/api/v1/sbom` 只读聚合路径与目录读同一可见域：SBOM 只含调用方可见空间内
/// 的资产（跨组织互不可见，无空间归属的存量资产不进非 Admin 结果）；成员关系目录
/// 按请求重载（撤权后旧可见域资产立即消失），目录损坏/可被组写时拒绝放行（403），
/// Admin 也不得绕过。
#[test]
fn sbom_listing_is_scoped_and_fails_closed_when_the_directory_is_broken() {
    let dir = std::env::temp_dir().join(format!("rongos-c2-sbom-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut store = TokenStore::empty();
    store.insert("admin-token", "alice".into(), ActorRole::Admin).unwrap();
    store.insert("bob-token", "bob".into(), ActorRole::EndUser).unwrap();
    store.insert("mallory-token", "mallory".into(), ActorRole::EndUser).unwrap();
    let tokens_path = dir.join("tokens.toml");
    store.save(&tokens_path).unwrap();

    // 两个组织：alpha（bob 挂 proj-a），beta（bob 无任何成员关系）
    let memberships_path = dir.join("memberships.toml");
    let org_bindings = "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
                        [[organization]]\nid = \"beta\"\ndepartments = [\"dept-b\"]\n";
    let bob_record = "[[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"bob\"\npost = \"qa\"\nnot_before = 0\npolicy_version = 1\n";
    std::fs::write(&memberships_path, format!("{org_bindings}{bob_record}")).unwrap();

    let mut svc = FactoryService::new(
        FakeRuntime,
        dir.join("factory.state.json"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("测试目录状态可加载")
    .with_auth(&dir.join("actors.toml"), Some(&tokens_path))
    .unwrap()
    .with_memberships(&memberships_path)
    .unwrap();
    // alpha: dept-a → proj-a；beta: dept-b → proj-b
    let mut proj_a = space("proj-a");
    proj_a.kind = SpaceKind::Project;
    proj_a.parent_id = Some("dept-a".into());
    let mut proj_b = space("proj-b");
    proj_b.kind = SpaceKind::Project;
    proj_b.parent_id = Some("dept-b".into());
    for sp in [space("dept-a"), proj_a, space("dept-b"), proj_b] {
        match svc.handle_uds(UdsCaller::root(None), FactoryRequest::SpaceCreate(sp)) {
            FactoryResponse::Ok => {}
            other => panic!("建空间失败: {other:?}"),
        }
    }
    // 资产目录：proj-a（bob 可见）、proj-b（beta 组织）、无空间归属的存量资产
    for (id, space_id) in [("comp-a", "proj-a"), ("comp-b", "proj-b"), ("comp-legacy", "")] {
        match svc.handle_uds(UdsCaller::root(None), FactoryRequest::AssetRegister(sbom_asset(id, space_id))) {
            FactoryResponse::Asset(_) => {}
            other => panic!("资产入库失败: {other:?}"),
        }
    }
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    factoryd::http::spawn_portal_server(format!("127.0.0.1:{port}"), Arc::new(Mutex::new(svc)))
        .expect("HTTP 门户应启动");

    // bob（alpha 的 QA）：只见本组织 proj-a 的资产；跨组织 comp-b 与无空间存量不外泄
    let (st_bob, bob_body) = http_call(port, "GET", "/api/v1/sbom", Some("bob-token"), None);
    assert_eq!(st_bob, 200);
    assert!(bob_body.contains("comp-a"), "{bob_body}");
    assert!(!bob_body.contains("comp-b"), "跨组织资产不得进 SBOM: {bob_body}");
    assert!(!bob_body.contains("comp-legacy"), "无空间归属的存量资产不进非 Admin 结果: {bob_body}");

    // 无任何成员关系的 EndUser：不得枚举他人组织的资产目录
    let (st_none, none_body) = http_call(port, "GET", "/api/v1/sbom", Some("mallory-token"), None);
    assert_eq!(st_none, 200);
    assert!(
        !none_body.contains("comp-a") && !none_body.contains("comp-b") && !none_body.contains("comp-legacy"),
        "无成员关系的主体不得见任何资产: {none_body}"
    );

    // Admin：全量（含无空间归属的存量资产）
    let (st_admin, admin_body) = http_call(port, "GET", "/api/v1/sbom", Some("admin-token"), None);
    assert_eq!(st_admin, 200);
    assert!(
        admin_body.contains("comp-a") && admin_body.contains("comp-b") && admin_body.contains("comp-legacy"),
        "{admin_body}"
    );

    // 岗位变化（成员关系删除）：只请求 /api/v1/sbom 也必须在下一次请求前重载目录，
    // 旧可见域的资产不得再出现
    std::fs::write(&memberships_path, org_bindings).unwrap();
    let (st_revoked, revoked_body) = http_call(port, "GET", "/api/v1/sbom", Some("bob-token"), None);
    assert_eq!(st_revoked, 200);
    assert!(!revoked_body.contains("comp-a"), "撤权后不得再见旧可见域资产: {revoked_body}");

    // 成员关系目录损坏：/api/v1/sbom 拒绝放行（403），Admin 也不得绕过
    std::fs::write(&memberships_path, "[[membership]\n").unwrap();
    let (st_broken, broken_body) = http_call(port, "GET", "/api/v1/sbom", Some("bob-token"), None);
    assert_eq!(st_broken, 403, "目录损坏必须拒绝放行: {broken_body}");
    assert!(
        broken_body.contains("成员关系目录不可用") && broken_body.contains("fail-closed"),
        "{broken_body}"
    );
    let (st_admin_broken, admin_broken_body) = http_call(port, "GET", "/api/v1/sbom", Some("admin-token"), None);
    assert_eq!(st_admin_broken, 403, "Admin 也不得绕过目录 fail-closed: {admin_broken_body}");

    // 可被组写入同样拒绝；目录恢复（内容与权限正常）后可继续放行
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(&memberships_path, format!("{org_bindings}{bob_record}")).unwrap();
    std::fs::set_permissions(&memberships_path, std::fs::Permissions::from_mode(0o664)).unwrap();
    let (st_perm, _) = http_call(port, "GET", "/api/v1/sbom", Some("admin-token"), None);
    assert_eq!(st_perm, 403, "组可写的目录同样拒绝放行");
    std::fs::set_permissions(&memberships_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (st_ok, _) = http_call(port, "GET", "/api/v1/sbom", Some("admin-token"), None);
    assert_eq!(st_ok, 200, "目录恢复后可继续放行");
    let _ = std::fs::remove_dir_all(&dir);
}
