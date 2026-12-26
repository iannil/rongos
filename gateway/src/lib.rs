//! gateway:LLM 推理网关(UDS,按 aid 记账;spec M3b + M6 并发/WAL/熔断)。
//! 与 agentd 平级:agentd 仅 Register/Unregister fire-and-forget;agent 经
//! librongos::llm_call 连入。M6 升级为有界并发连接池 + 上游熔断器。

pub mod config;
pub mod cred;
pub mod ledger;
pub mod models;
pub mod route;
pub mod telemetry;
pub mod upstream;
pub mod usage;

use abi::{read_msg, write_msg, GatewayRequest};
use route::{CallMeta, Route, Upstream};
use std::io::Result;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};

/// 最大并发在途连接数(防恶意连接风暴耗尽线程)
const MAX_CONCURRENT_CONNS: usize = 64;

/// M12:主上游模型协议类型(Anthropic Messages 或 OpenAI 兼容 Chat Completions: DeepSeek/Qwen/OpenRouter/Ollama/vLLM)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Anthropic,
    OpenAi,
}

impl Provider {
    pub fn from_env_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "openai" | "openai-compat" | "deepseek" | "qwen" | "dashscope" | "openrouter" | "ollama" | "vllm" => {
                Self::OpenAi
            }
            _ => Self::Anthropic,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub provider: Provider,
    pub upstream_url: String,
    pub api_key: Option<String>,
    pub model: String,
    /// 探针自检:启动即无凭据外发一次,401/403=链路通,打印后退出(spec §3.7)
    pub probe: bool,
    /// M5:local 第三上游(OpenAI 兼容;线 2 起由 RONGOS_LLM_LOCAL_UPSTREAM 决定)
    pub local_url: Option<String>,
    /// 线 2:本地模型名(任务档 id);本地调用一律用它,不看调用方传的 model(L2-14)
    pub local_model: Option<String>,
    /// 线 2:路由;没写 RONGOS_LLM_ROUTE 时按兼容规则取(规格 §6.7)
    pub route: Route,
    /// 线 2:外网是否配置过(显式写了上游地址或有 key);没配置等同远端不可用(L2-9)
    pub remote_configured: bool,
    /// 15.2:Embedding 上游地址(RONGOS_EMBEDDING_UPSTREAM;未配置时 Embedding 请求拒绝)
    pub embedding_url: Option<String>,
    /// 15.2:Embedding 缺省模型(RONGOS_EMBEDDING_MODEL);请求未给 model 时使用
    pub embedding_model: Option<String>,
    /// 15.3:配置了模型别名表(RONGOS_LLM_MODEL_ALIASES);别名不能证明商业模型已通过
    pub model_aliased: bool,
}

/// 线 2:当前生效的配置(规格 §6.5)。每条连接进来时取一份快照;重载只替换这里,在途请求继续用旧快照。
pub struct ConfigSlot {
    current: Mutex<Arc<Config>>,
}

impl ConfigSlot {
    pub fn new(cfg: Config) -> Self {
        Self { current: Mutex::new(Arc::new(cfg)) }
    }

    pub fn load(&self) -> Arc<Config> {
        self.current.lock().unwrap().clone()
    }

    fn store(&self, cfg: Config) {
        *self.current.lock().unwrap() = Arc::new(cfg);
    }
}

/// SIGHUP 处理函数只往管道写一个字节(异步信号安全);真正的重载在重载线程里做。
static SIGHUP_PIPE_WRITE: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_sighup(_sig: libc::c_int) {
    let fd = SIGHUP_PIPE_WRITE.load(Ordering::Relaxed);
    if fd >= 0 {
        let b = [0u8; 1];
        unsafe {
            let _ = libc::write(fd, b.as_ptr() as *const libc::c_void, 1);
        }
    }
}

/// 装上 SIGHUP 处理并返回管道读端;装不上返回 None(网关照常服务,只是不能热重载)。
fn install_sighup() -> Option<i32> {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        eprintln!("gateway: 装不上 SIGHUP 处理(pipe 失败),热重载不可用");
        return None;
    }
    SIGHUP_PIPE_WRITE.store(fds[1], Ordering::Relaxed);
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_sighup as *const () as usize;
        // SA_RESTART:被信号打断的 accept/read 自动重启,不会误丢在途连接
        sa.sa_flags = libc::SA_RESTART;
        if libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut()) != 0 {
            eprintln!("gateway: 装不上 SIGHUP 处理(sigaction 失败),热重载不可用");
            return None;
        }
    }
    Some(fds[0])
}

/// 重载线程:每次被 SIGHUP 唤醒就重读 env 文件、装配新配置、原子替换并复位熔断器。
fn spawn_reloader(slot: Arc<ConfigSlot>, read_fd: i32, breaker: Arc<upstream::CircuitBreaker>) {
    std::thread::spawn(move || loop {
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(read_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n == 0 {
            return;
        }
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        let cfg = config::load_config();
        warn_if_no_key(&cfg);
        eprintln!("{}", route_line(&cfg));
        apply_reload(&slot, &breaker, cfg);
    });
}

/// 换配置 + 复位熔断器这一对动作(重载线程与单测共用):
/// 换上的上游地址 / 密钥可能已变,旧失败不再算数。
fn apply_reload(slot: &ConfigSlot, breaker: &upstream::CircuitBreaker, cfg: Config) {
    slot.store(cfg);
    breaker.reset();
}

/// 启动与每次重载后:上游是 https 却没有 key,外网调用不可用。
fn warn_if_no_key(cfg: &Config) {
    if cfg.upstream_url.starts_with("https://") && cfg.api_key.is_none() {
        eprintln!("gateway: 未配置上游 API Key(RONGOS_LLM_KEY_FILE/RONGOS_ANTHROPIC_KEY_FILE),外网 LLM 调用不可用");
    }
}

/// 把自己的 pid 写到 RONGOS_LLM_PID_FILE(缺省 /run/rongos/gateway.pid);rongos-model 靠它发 SIGHUP。
fn write_pid_file() {
    let path = config::pid_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(e) = std::fs::write(&path, format!("{}\n", std::process::id())) {
        eprintln!("gateway: 写不了 pid 文件 {}: {e};rongos-model 将无法热重载网关", path.display());
    }
}

/// 规格 §6.6 的第一行:启动与每次重载后各打一次。
pub fn route_line(cfg: &Config) -> String {
    format!(
        "gateway: route={} local={} local_model={}",
        cfg.route.as_str(),
        cfg.local_url.as_deref().unwrap_or("none"),
        cfg.local_model.as_deref().unwrap_or("none"),
    )
}

/// 规格 §6.4:按「路由 + 实际用到的上游」记指标。
fn count_upstream(metrics: &telemetry::GatewayMetrics, route: Route, meta: &CallMeta) {
    use std::sync::atomic::Ordering::Relaxed;
    match (route, meta.upstream) {
        (Route::LocalFirst, Some(Upstream::Local)) if !meta.fell_back => {
            metrics.local_first.fetch_add(1, Relaxed);
        }
        (Route::LocalOnly, Some(Upstream::Local)) => {
            metrics.local_only.fetch_add(1, Relaxed);
        }
        (Route::RemoteFirst, Some(Upstream::Local)) if meta.fell_back => {
            metrics.fallback_local.fetch_add(1, Relaxed);
        }
        _ => {}
    }
}

struct ConnPermit {
    sem: Arc<(Mutex<usize>, Condvar)>,
}

impl ConnPermit {
    fn acquire(sem: Arc<(Mutex<usize>, Condvar)>) -> Self {
        let (lock, cv) = &*sem;
        let mut active = lock.lock().unwrap();
        while *active >= MAX_CONCURRENT_CONNS {
            active = cv.wait(active).unwrap();
        }
        *active += 1;
        drop(active);
        Self { sem }
    }
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        let (lock, cv) = &*self.sem;
        let mut active = lock.lock().unwrap();
        *active = active.saturating_sub(1);
        cv.notify_one();
    }
}

fn notify_ready() {
    let Ok(path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    notify_ready_at(Path::new(&path));
}

fn notify_ready_at(path: &Path) {
    let Ok(socket) = UnixDatagram::unbound() else {
        return;
    };
    let _ = socket.send_to(b"READY=1\nSTATUS=gateway socket bound\n", path);
}

pub fn run(sock_path: &Path, proc_dir: &Path, ledger_path: &Path, cfg: Config) -> Result<()> {
    // 探针在 bind 之前:探针进程退出后 watch 循环会再拉起,不留半开 socket
    if cfg.probe {
        // fix-now I-2:探针=无凭据是不变式,须强制剥离
        std::process::exit(upstream::probe(&Config { api_key: None, ..cfg }));
    }
    let (ledger, usage_server) = usage::start(ledger_path, sock_path).map_err(std::io::Error::other)?;
    // 线 2:先装 SIGHUP 与重载线程、写 pid 文件,再 bind
    let slot = Arc::new(ConfigSlot::new(cfg));
    // 熔断器先于重载线程建好:重载线程换完配置要把它复位
    let breaker = Arc::new(upstream::CircuitBreaker::default_production());
    if let Some(read_fd) = install_sighup() {
        spawn_reloader(slot.clone(), read_fd, breaker.clone());
    }
    write_pid_file();
    let c = slot.load();
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    // M10:允许非 root 托管 agent 连接 gateway UDS(身份由 SO_PEERCRED 严格校验)
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o666));
    }
    notify_ready();
    warn_if_no_key(&c);
    println!(
        "gateway ready (provider={:?}, upstream={}, model={}, max_conns={MAX_CONCURRENT_CONNS})",
        c.provider, c.upstream_url, c.model
    );
    eprintln!("{}", route_line(&c));

    let streams = Arc::new(ledger::StreamRegistry::default());
    let metrics = Arc::new(telemetry::GatewayMetrics::default());
    let audit = Arc::new(telemetry::AuditLogger::from_env());
    if let Ok(addr) = std::env::var("RONGOS_GATEWAY_METRICS_ADDR") {
        if !addr.is_empty() {
            telemetry::spawn_http_server(addr, metrics.clone());
        }
    }
    let daemon_uid = unsafe { libc::geteuid() };
    let sem = Arc::new((Mutex::new(0usize), Condvar::new()));
    let proc_dir = proc_dir.to_path_buf();
    let ledger_path = ledger_path.to_path_buf();

    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let permit = ConnPermit::acquire(sem.clone());
        let ledger = ledger.clone();
        let streams = streams.clone();
        let breaker = breaker.clone();
        let metrics = metrics.clone();
        let audit = audit.clone();
        let proc_dir = proc_dir.clone();
        let ledger_path = ledger_path.clone();
        let slot = slot.clone();
        let metered = usage_server.is_some();
        let registrar = usage_server.as_ref().is_none_or(|server| server.trusted_registrar(&s));

        std::thread::spawn(move || {
            let _permit = permit;
            // 线 2:这条连接用此刻生效的配置快照;之后的热重载不影响它
            let cfg = slot.load();
            let peer_cred = cred::peer_cred(&s);
            let peer_pid = peer_cred.map(|(pid, _)| pid);
            #[derive(serde::Deserialize)]
            #[serde(untagged)]
            enum Frame {
                Lifecycle(abi::GatewayLifecycle),
                General(GatewayRequest),
            }
            // Legacy gateways ignore the optional registration field and have
            // no handler for replay. Never downgrade a replay to AgentExited.
            let frame = if metered { read_msg(&mut s) } else { read_msg(&mut s).map(Frame::General) };
            let Ok(frame) = frame else { return };
            use std::sync::atomic::Ordering::Relaxed;
            let account = matches!(frame, Frame::Lifecycle(_) | Frame::General(
                GatewayRequest::Register { .. } | GatewayRequest::Unregister { .. } | GatewayRequest::AgentExited { .. }
            ));
            if account && (!registrar || (matches!(frame, Frame::Lifecycle(_))
                && peer_pid.is_some_and(|pid| cred::aid_for_pid(&proc_dir, pid).is_some()))) {
                metrics.auth_denied.fetch_add(1, Relaxed);
                eprintln!("gateway: unauthorized account notification");
                let _ = write_msg(&mut s, &abi::GatewayResponse::Err {
                    code: abi::EPERM,
                    message: "untrusted registrar".into(),
                });
                return;
            }
            let req = match frame {
                Frame::General(req) => req,
                Frame::Lifecycle(msg) => {
                    let resp = usage::meter::lifecycle(&mut ledger.lock().unwrap(), msg);
                    let _ = write_msg(&mut s, &resp);
                    return;
                }
            };
            eprintln!("gateway: {:?}", std::mem::discriminant(&req));
            match req {
                GatewayRequest::Cancel { aid, request_id } => {
                    if peer_pid.and_then(|pid| cred::registration_for_pid(&proc_dir, pid)).is_some_and(|(_, registered)| !registered) {
                        metrics.auth_denied.fetch_add(1, Relaxed);
                        let _ = write_msg(&mut s, &abi::GatewayResponse::Err { code: abi::EPERM, message: "unregistered process".into() });
                        return;
                    }
                    let resp = ledger::handle_cancel(&streams, &proc_dir, peer_cred, daemon_uid, aid, request_id);
                    if matches!(resp, abi::GatewayResponse::Err { code, .. } if code == abi::EPERM) {
                        metrics.auth_denied.fetch_add(1, Relaxed);
                    }
                    let _ = write_msg(&mut s, &resp);
                }
                GatewayRequest::LlmStream { aid, request_id, system, prompt, max_tokens, messages, tools, model } => {
                    let up = |c: &Config, sys: &str, pr: &str, ms: &[abi::LlmMessage], ts: &[serde_json::Value], mo: Option<&str>, mt: u32, cancel: &std::sync::atomic::AtomicBool, cb: &mut dyn FnMut(upstream::StreamChunk) -> bool| {
                        upstream::call_primary_stream_policy(metered, c, sys, pr, ms, ts, mo, mt, cancel, |ch| cb(ch))
                    };
                    let loc = |c: &Config, sys: &str, pr: &str, ms: &[abi::LlmMessage], ts: &[serde_json::Value], mo: Option<&str>, mt: u32, cancel: &std::sync::atomic::AtomicBool, cb: &mut dyn FnMut(upstream::StreamChunk) -> bool| {
                        upstream::call_openai_stream_policy(metered, c, sys, pr, ms, ts, mo, mt, cancel, |ch| cb(ch))
                    };
                    let mut meta = CallMeta::default();
                    let resp = ledger::handle_stream(
                        &ledger,
                        &streams,
                        &proc_dir,
                        peer_pid,
                        &ledger_path,
                        &cfg,
                        &breaker,
                        up,
                        loc,
                        |chunk| {
                            write_msg(
                                &mut s,
                                &abi::GatewayResponse::LlmChunk {
                                    text_delta: chunk.text_delta,
                                    tool_calls_delta: chunk.tool_calls_delta,
                                },
                            )
                            .is_ok()
                        },
                        aid,
                        request_id,
                        &system,
                        &prompt,
                        &messages,
                        &tools,
                        model.as_deref(),
                        max_tokens,
                        1,
                        &mut meta,
                    );
                    let used = meta.upstream.map(|u| u.as_str()).unwrap_or("none");
                    if matches!(resp, abi::GatewayResponse::LlmDone { cancelled: false, .. }) {
                        count_upstream(&metrics, cfg.route, &meta);
                    }
                    match &resp {
                        abi::GatewayResponse::LlmDone { input_tokens, output_tokens, cancelled: false, .. } => {
                            metrics.llm_calls.fetch_add(1, Relaxed);
                            metrics.llm_stream_calls.fetch_add(1, Relaxed);
                            metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                            metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "ok", *input_tokens, *output_tokens, used);
                            }
                        }
                        abi::GatewayResponse::LlmDone { input_tokens, output_tokens, cancelled: true, .. } => {
                            metrics.llm_cancelled.fetch_add(1, Relaxed);
                            metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                            metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "cancelled", *input_tokens, *output_tokens, used);
                            }
                        }
                        abi::GatewayResponse::Err { code, .. } if *code == abi::EAGAIN => {
                            metrics.quota_denied.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "quota_denied", 0, 0, used);
                            }
                        }
                        abi::GatewayResponse::Err { code, .. } if *code == abi::EPERM => {
                            metrics.auth_denied.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "auth_denied", 0, 0, used);
                            }
                        }
                        abi::GatewayResponse::Err { .. } => {
                            metrics.llm_errors.fetch_add(1, Relaxed);
                            if let Some(a) = audit.as_ref() {
                                a.record(aid, "error", 0, 0, used);
                            }
                        }
                        _ => {}
                    }
                    let _ = write_msg(&mut s, &resp);
                }
                GatewayRequest::Embedding { aid, model, inputs, dimensions, max_tokens } => {
                    let resp = ledger::handle_embedding(
                        &ledger,
                        &proc_dir,
                        peer_pid,
                        &ledger_path,
                        &cfg,
                        &upstream::call_embedding,
                        aid,
                        model.as_deref(),
                        &inputs,
                        dimensions,
                        max_tokens,
                        1,
                    );
                    if let Some(a) = audit.as_ref() {
                        match &resp {
                            abi::GatewayResponse::EmbeddingResult { input_tokens, .. } => {
                                a.record(aid, "ok", *input_tokens, 0, ledger::EMBEDDING_UPSTREAM_STR);
                            }
                            abi::GatewayResponse::Err { code, .. } => {
                                let status = match *code {
                                    abi::EAGAIN => "quota_denied",
                                    abi::EPERM => "auth_denied",
                                    _ => "error",
                                };
                                a.record(aid, status, 0, 0, ledger::EMBEDDING_UPSTREAM_STR);
                            }
                            _ => {}
                        }
                    }
                    let _ = write_msg(&mut s, &resp);
                }
                GatewayRequest::RouteStatus => {
                    // 15.3 / 8.09:托管 agent 不得读取网关配置状态;非托管调用方可读无密钥快照
                    let resp = if peer_pid.is_some_and(|pid| cred::aid_for_pid(&proc_dir, pid).is_some()) {
                        abi::GatewayResponse::Err {
                            code: abi::EPERM,
                            message: "托管 agent 不得读取网关配置状态".into(),
                        }
                    } else {
                        let st = route::live_route_state(&cfg);
                        abi::GatewayResponse::RouteStatus {
                            route: st.route.as_str().to_string(),
                            provider: st.provider.to_string(),
                            model: st.model,
                            remote_configured: st.remote_configured,
                            api_key_present: st.api_key_present,
                            local_configured: st.local_configured,
                            embedding_configured: st.embedding_configured,
                            model_aliased: st.model_aliased,
                        }
                    };
                    let _ = write_msg(&mut s, &resp);
                }
                other => {
                    let req_aid = match &other {
                        GatewayRequest::LlmCall { aid, .. }
                        | GatewayRequest::Register { aid, .. }
                        | GatewayRequest::Unregister { aid }
                        | GatewayRequest::AgentExited { aid } => *aid,
                        _ => 0,
                    };
                    let is_llm = matches!(other, GatewayRequest::LlmCall { .. });
                    let mut meta = CallMeta::default();
                    let resp = ledger::handle_concurrent_ext(
                        &ledger,
                        &proc_dir,
                        peer_pid,
                        &ledger_path,
                        &cfg,
                        &breaker,
                        &|c, sys, pr, ms, ts, mo, mt| upstream::call_primary_ext_policy(metered, c, sys, pr, ms, ts, mo, mt),
                        &|c, sys, pr, ms, ts, mo, mt| upstream::call_openai_ext_policy(metered, c, sys, pr, ms, ts, mo, mt),
                        other,
                        1,
                        &mut meta,
                    );
                    if is_llm {
                        let used = meta.upstream.map(|u| u.as_str()).unwrap_or("none");
                        if matches!(resp, abi::GatewayResponse::LlmResult { .. }) {
                            count_upstream(&metrics, cfg.route, &meta);
                        }
                        match &resp {
                            abi::GatewayResponse::LlmResult { input_tokens, output_tokens, .. } => {
                                metrics.llm_calls.fetch_add(1, Relaxed);
                                metrics.tokens_in.fetch_add(*input_tokens, Relaxed);
                                metrics.tokens_out.fetch_add(*output_tokens, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "ok", *input_tokens, *output_tokens, used);
                                }
                            }
                            abi::GatewayResponse::Err { code, .. } if *code == abi::EAGAIN => {
                                metrics.quota_denied.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "quota_denied", 0, 0, used);
                                }
                            }
                            abi::GatewayResponse::Err { code, .. } if *code == abi::EPERM => {
                                metrics.auth_denied.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "auth_denied", 0, 0, used);
                                }
                            }
                            abi::GatewayResponse::Err { .. } => {
                                metrics.llm_errors.fetch_add(1, Relaxed);
                                if let Some(a) = audit.as_ref() {
                                    a.record(req_aid, "error", 0, 0, used);
                                }
                            }
                            _ => {}
                        }
                    }
                    let _ = write_msg(&mut s, &resp);
                }
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::Route;
    use std::time::Duration;

    #[test]
    fn sends_systemd_ready_notification_to_notify_socket() {
        let path = std::env::temp_dir().join(format!("rongos-notify-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let receiver = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        notify_ready_at(&path);

        let mut message = [0_u8; 128];
        let size = receiver.recv(&mut message).unwrap();
        assert_eq!(&message[..size], b"READY=1\nSTATUS=gateway socket bound\n");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn apply_reload_swaps_the_config_and_resets_the_breaker() {
        let env = |_k: &str| -> Option<String> { None };
        let cfg_a = config::load_from(&config::FileConfig::default(), &env);
        let cfg_b = config::load_from(&config::FileConfig::parse("RONGOS_LLM_ROUTE=local-only\n"), &env);
        assert_eq!(cfg_a.route, Route::RemoteOnly);
        assert_eq!(cfg_b.route, Route::LocalOnly);

        let slot = ConfigSlot::new(cfg_a);
        let breaker = upstream::CircuitBreaker::new(1, Duration::from_secs(30));
        breaker.record_failure();
        assert!(!breaker.allow(), "阈值 1:一次失败即熔断");

        apply_reload(&slot, &breaker, cfg_b);
        assert_eq!(slot.load().route, Route::LocalOnly, "重载后生效的应是新配置");
        assert!(breaker.allow(), "重载后熔断器应复位");
    }
}
