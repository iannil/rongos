//! H2 回归：工具调用与健康探测在全局服务锁之外执行，在途调用有上限。
//! 插件是 mcp_http + 不可达 URL，执行器是会阻塞的替身：宿主上不执行任何命令。

use factory_core::governance::ActorRole;
use factory_core::runtime::MockRuntimeClient;
use factory_toolbus::proxy::{ToolExecError, ToolExecutor, MAX_INFLIGHT_TOOL_CALLS};
use factory_toolbus::{ToolPlugin, ToolProxyRequest, ToolProxyResponse};
use factoryd::cred::UdsCaller;
use factoryd::{
    handle_http_unlocked, handle_uds_unlocked, Deferred, FactoryRequest, FactoryResponse,
    FactoryService,
};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const PLUGIN_TOML: &str = r#"id = "kb-docs"
name = "kb-docs"
stage = "project_mgmt"
slot = "kb.docs"
version = "0.1.0"

[transport]
kind = "mcp_http"
url = "http://127.0.0.1:1/"

[[methods]]
name = "read"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false
"#;

/// 替身执行器的闸门：每次 `execute` 先报一次到，再等放行，最多等 5 秒。
/// 5 秒上限让“控制面被锁住”的回归表现为断言失败，而不是测试挂死。
#[derive(Default)]
struct Gate {
    entered: Mutex<usize>,
    entered_cv: Condvar,
    released: Mutex<bool>,
    released_cv: Condvar,
}

impl Gate {
    fn enter(&self) {
        let mut n = self.entered.lock().unwrap();
        *n += 1;
        self.entered_cv.notify_all();
    }

    fn wait_released(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut released = self.released.lock().unwrap();
        while !*released {
            let (guard, _) = self
                .released_cv
                .wait_timeout(released, Duration::from_millis(50))
                .unwrap();
            released = guard;
            assert!(Instant::now() < deadline, "替身执行器等放行超过 5 秒");
        }
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.released_cv.notify_all();
    }

    fn reset(&self) {
        *self.released.lock().unwrap() = false;
    }

    fn wait_entered(&self, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut entered = self.entered.lock().unwrap();
        while *entered < n {
            let (guard, _) = self
                .entered_cv
                .wait_timeout(entered, Duration::from_millis(50))
                .unwrap();
            entered = guard;
            assert!(Instant::now() < deadline, "10 秒内只有 {} 个调用进入执行器", *entered);
        }
    }
}

#[derive(Clone, Default)]
struct BlockingExec {
    gate: Arc<Gate>,
}

impl ToolExecutor for BlockingExec {
    fn execute(
        &self,
        _plugin: &ToolPlugin,
        _method: &str,
        _arguments: &serde_json::Value,
        _root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError> {
        self.gate.enter();
        self.gate.wait_released();
        Ok(json!({ "ok": true }))
    }
}

type Svc = Arc<Mutex<FactoryService<MockRuntimeClient, BlockingExec>>>;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rongos-h2-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["workspaces/wf", "shared", "tools.d", "proc"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::fs::write(dir.join("tools.d").join("kb-docs.toml"), PLUGIN_TOML).unwrap();
    std::fs::write(dir.join("proc").join("1"), "aid=1\nparent=0\npid=5555\n").unwrap();
    dir
}

fn boot(dir: &Path) -> (Svc, Arc<Gate>) {
    let exec = BlockingExec::default();
    let gate = exec.gate.clone();
    let mut svc = FactoryService::with_executor(
        MockRuntimeClient::default(),
        exec,
        dir.join("factory.state.json"),
        dir.join("audit.jsonl"),
        dir.join("spaces"),
        dir.join("tools.d"),
        dir.join("shared"),
        dir.join("workspaces"),
    )
    .expect("状态可加载");
    svc.proc_dir = dir.join("proc");
    svc.proxy.grant(1, ["kb.docs".to_string()], dir.join("workspaces").join("wf"));
    (Arc::new(Mutex::new(svc)), gate)
}

fn caller() -> UdsCaller {
    UdsCaller { uid: 0, gid: 0, pid: Some(5555) }
}

fn invoke() -> FactoryRequest {
    FactoryRequest::ToolProxy(ToolProxyRequest::Invoke {
        aid: 1,
        slot: "kb.docs".into(),
        method: "read".into(),
        arguments: json!({}),
    })
}

fn spawn_invoke(svc: &Svc) -> std::thread::JoinHandle<FactoryResponse> {
    let svc = svc.clone();
    std::thread::spawn(move || handle_uds_unlocked(&svc, caller(), invoke()))
}

fn tool_audit_lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("audit.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains("\"kind\":\"tool_proxy\""))
        .map(ToString::to_string)
        .collect()
}

#[test]
fn control_plane_is_not_blocked_while_a_tool_call_runs() {
    let dir = tmp("not-blocked");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);

    let start = Instant::now();
    let resp = handle_uds_unlocked(&svc, caller(), FactoryRequest::SpaceList);
    let elapsed = start.elapsed();
    assert!(matches!(resp, FactoryResponse::Spaces(_)), "控制面请求应正常返回: {resp:?}");
    assert!(elapsed < Duration::from_secs(1), "工具调用在途时控制面被阻塞了 {elapsed:?}");

    gate.release();
    let resp = worker.join().unwrap();
    assert!(
        matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })),
        "{resp:?}"
    );
    assert_eq!(tool_audit_lines(&dir).len(), 1, "放行的调用必须落一条工具审计");
}

#[test]
fn the_seventeenth_concurrent_call_is_rejected_and_the_slot_comes_back() {
    let dir = tmp("cap");
    let (svc, gate) = boot(&dir);

    let workers: Vec<_> = (0..MAX_INFLIGHT_TOOL_CALLS).map(|_| spawn_invoke(&svc)).collect();
    gate.wait_entered(MAX_INFLIGHT_TOOL_CALLS);

    let denied = handle_uds_unlocked(&svc, caller(), invoke());
    match denied {
        FactoryResponse::ToolProxy(ToolProxyResponse::Err { code, message }) => {
            assert_eq!(code, abi::EAGAIN);
            assert_eq!(message, "工具调用并发已达上限: 在途 16 / 上限 16");
        }
        other => panic!("第 17 个调用必须被拒: {other:?}"),
    }
    {
        let g = svc.lock().unwrap();
        let last = g.proxy.audit_log.last().unwrap();
        assert!(!last.allowed);
        assert_eq!(last.deny_reason, "inflight_limit");
    }
    assert_eq!(
        tool_audit_lines(&dir).iter().filter(|l| l.contains("inflight_limit")).count(),
        1,
        "超限拒绝也要落盘"
    );

    gate.release();
    for w in workers {
        let resp = w.join().unwrap();
        assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    }

    // 丢弃一个 PreparedCall（不 run、不 finish）后名额归还：
    // 15 个在途时第 16 个放行；丢弃它之后再放行一个，只有名额归还了才可能。
    gate.reset();
    let workers: Vec<_> = (0..MAX_INFLIGHT_TOOL_CALLS - 1).map(|_| spawn_invoke(&svc)).collect();
    gate.wait_entered(MAX_INFLIGHT_TOOL_CALLS + MAX_INFLIGHT_TOOL_CALLS - 1);
    let first = svc.lock().unwrap().begin_uds(caller(), invoke());
    assert!(matches!(first, Deferred::Tool(_)), "15 个在途时第 16 个应放行");
    drop(first);
    let second = svc.lock().unwrap().begin_uds(caller(), invoke());
    assert!(matches!(second, Deferred::Tool(_)), "丢弃 PreparedCall 后名额必须归还");
    drop(second);

    gate.release();
    for w in workers {
        let resp = w.join().unwrap();
        assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    }
}

#[test]
fn a_call_in_flight_survives_a_revocation() {
    let dir = tmp("revoke");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);
    svc.lock().unwrap().proxy.revoke(1);

    gate.release();
    let resp = worker.join().unwrap();
    assert!(matches!(resp, FactoryResponse::ToolProxy(ToolProxyResponse::Result { ok: true, .. })), "{resp:?}");
    let g = svc.lock().unwrap();
    let last = g.proxy.audit_log.last().unwrap();
    assert!(last.allowed);
    assert_eq!(last.aid, 1);
}

#[test]
fn a_call_that_finishes_after_a_halt_is_not_persisted() {
    let dir = tmp("halt");
    let (svc, gate) = boot(&dir);

    let worker = spawn_invoke(&svc);
    gate.wait_entered(1);

    // 让审计日志写不进去，再发一个会写审计的请求：服务停机。
    let audit = dir.join("audit.jsonl");
    let _ = std::fs::remove_file(&audit);
    std::fs::create_dir(&audit).unwrap();
    let halted = handle_uds_unlocked(&svc, caller(), FactoryRequest::SpaceList);
    assert!(matches!(halted, FactoryResponse::Err { code, .. } if code == abi::EIO), "{halted:?}");
    assert!(svc.lock().unwrap().is_halted());
    let before = svc.lock().unwrap().proxy.audit_log.len();

    gate.release();
    let resp = worker.join().unwrap();
    assert!(
        matches!(resp, FactoryResponse::Err { code, .. } if code == abi::EIO),
        "停机后完成的调用必须返回 EIO: {resp:?}"
    );
    assert_eq!(svc.lock().unwrap().proxy.audit_log.len(), before, "停机后不得再记工具审计");
}

#[test]
fn health_check_begin_only_snapshots_the_registry() {
    let dir = tmp("health");
    let (svc, _gate) = boot(&dir);

    let mut g = svc.lock().unwrap();
    let deferred = g.begin_uds(caller(), FactoryRequest::ToolHealthCheck);
    let plugins = match deferred {
        Deferred::Health(plugins) => plugins,
        Deferred::Immediate(other) => panic!("健康探测应只取快照: {other:?}"),
        Deferred::Tool(_) => panic!("健康探测不应产生工具调用"),
        Deferred::Knowledge(_) => panic!("健康探测不得发起受控检索"),
        Deferred::Inspection(_) => panic!("健康探测不得发起节点检查"),
    };
    assert_eq!(plugins.len(), 1);
    let reports: Vec<_> = plugins.iter().map(ToolPlugin::health_check).collect();
    assert_eq!(reports, g.tools.health_check_all());
    // 2026-12-18 起 mcp_http 健康检查是真实 MCP 探活，测试插件的 URL 不可达，所以报不健康
    assert!(!reports[0].healthy, "不可达 URL 的真实探活必须报不健康: {:?}", reports[0]);
}

#[test]
fn tool_proxy_through_the_http_path_is_denied() {
    let dir = tmp("http-deny");
    let (svc, _gate) = boot(&dir);

    let deferred = svc.lock().unwrap().begin_as(
        "http-test",
        ActorRole::Admin,
        FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
    );
    match deferred {
        Deferred::Immediate(FactoryResponse::Err { code, message }) => {
            assert_eq!(code, abi::EPERM);
            assert_eq!(message, "Tool Proxy 只能经 UDS 调用");
        }
        Deferred::Immediate(other) => panic!("HTTP 路径的 Tool Proxy 必须被拒: {other:?}"),
        _ => panic!("HTTP 路径的 Tool Proxy 必须当场被拒"),
    }
}

#[test]
fn the_http_unlocked_entry_runs_a_health_check_and_denies_tool_proxy() {
    let dir = tmp("http-entry");
    let (svc, _gate) = boot(&dir);
    svc.lock()
        .unwrap()
        .tokens
        .insert("h2-token", "h2-test".into(), ActorRole::Admin)
        .expect("令牌可登记");

    let health =
        handle_http_unlocked(&svc, Some("Bearer h2-token"), FactoryRequest::ToolHealthCheck).expect("令牌有效");
    match health {
        FactoryResponse::ToolHealth(reports) => {
            assert_eq!(reports.len(), 1);
            // 2026-12-18 起 mcp_http 健康检查是真实 MCP 探活，测试插件的 URL 不可达，所以报不健康
            assert!(!reports[0].healthy, "不可达 URL 的真实探活必须报不健康: {:?}", reports[0]);
        }
        other => panic!("预期 ToolHealth，得到 {other:?}"),
    }

    let denied = handle_http_unlocked(
        &svc,
        Some("Bearer h2-token"),
        FactoryRequest::ToolProxy(ToolProxyRequest::ListTools { aid: 1 }),
    )
    .expect("令牌有效");
    match denied {
        FactoryResponse::Err { code, message } => {
            assert_eq!(code, abi::EPERM);
            assert_eq!(message, "Tool Proxy 只能经 UDS 调用");
        }
        other => panic!("HTTP 入口的 Tool Proxy 必须被拒，得到 {other:?}"),
    }

    assert!(
        handle_http_unlocked(&svc, None, FactoryRequest::SpaceList).is_err(),
        "没有令牌必须认证失败"
    );
}

#[test]
fn entry_points_do_not_call_the_locked_handlers() {
    let main = include_str!("../src/main.rs");
    let http = include_str!("../src/http.rs");
    assert!(!main.contains("handle_uds("), "main.rs 不得在持锁时调用 handle_uds");
    assert!(!http.contains("handle_http("), "http.rs 不得在持锁时调用 handle_http");
}
