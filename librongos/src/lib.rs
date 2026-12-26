//! ABI shim:函数签名与未来系统调用一致,内部经 UDS 调 agentd。
//! 换真内核 API 时,调用方代码零改动。

mod control;
pub use control::{control_deadline, with_control_deadline};
pub use abi::{ENV_AID, SOCK_PATH};

use abi::{read_msg, write_msg, sock_path, Aid, AgentInfo, AgentSpec, ExitStatus, GatewayRequest, GatewayResponse, Request, Response};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

/// M11:分配进程内单调递增的流式 LLM 请求 ID(可传给 llm_chat_stream_with_id / llm_cancel)
pub fn next_request_id() -> u64 {
    NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Debug, PartialEq)]
pub enum AbiError {
    Again,       // EAGAIN:配额拒绝
    NoSuchAgent, // ESRCH
    Permission,  // EPERM
    Invalid,     // EINVAL
    Io(String),
}

/// SIGUSR1 协作暂停标志(spec §3.1):handler 只做这一件事(信号安全,无分配无 IO);
/// 轮询节奏归 agent 主循环。经 libc::signal 安装(BSD 语义,自动重启被中断的 syscall)。
static SUSPEND_FLAG: AtomicBool = AtomicBool::new(false);
static INSTALL_SIGNAL: std::sync::Once = std::sync::Once::new();

extern "C" fn on_suspend_signal(_: libc::c_int) {
    SUSPEND_FLAG.store(true, Ordering::Relaxed);
}

/// 预装 SIGUSR1 handler。惰性(首次 ABI 调用时)——链接本库且启动即调库的 agent,
/// 效果等价"进程启动预装"。SIGUSR1 默认处置是终止进程,未装 handler 的进程收到即死,
/// 故所有经 call() 的调用方在首个请求前必然已装好。
pub fn install_suspend_handler() {
    INSTALL_SIGNAL.call_once(|| unsafe {
        libc::signal(libc::SIGUSR1, on_suspend_signal as *const () as libc::sighandler_t);
    });
}

/// agent 主循环周期调用:true 时应序列化状态并调 checkpoint_suspend()(spec §3.1)
pub fn suspend_requested() -> bool {
    SUSPEND_FLAG.load(Ordering::Relaxed)
}

/// checkpoint_suspend 被服务端拒绝时由 agent 主动清标志:防止主循环对毒 flag 热循环重试
/// (成功路径无需清——agentd 随即 SIGKILL 终止该进程,标志随进程消亡)
pub fn clear_suspend_requested() {
    SUSPEND_FLAG.store(false, Ordering::Relaxed);
}

pub fn call(req: Request) -> Result<Response, AbiError> {
    install_suspend_handler();
    let resp: Response = if let Some(until) = control_deadline().filter(|_| !matches!(req, Request::Wait { .. })) {
        control::exchange(&req, until).map_err(|e| AbiError::Io(e.to_string()))?
    } else {
        let mut s = UnixStream::connect(sock_path()).map_err(|e| AbiError::Io(e.to_string()))?;
        write_msg(&mut s, &req).map_err(|e| AbiError::Io(e.to_string()))?;
        read_msg(&mut s).map_err(|e| AbiError::Io(e.to_string()))?
    };
    match resp {
        Response::Err { code, message } => Err(err_from(code, message)),
        ok => Ok(ok),
    }
}

pub fn spawn(spec: &AgentSpec) -> Result<Aid, AbiError> {
    match call(Request::Spawn(spec.clone()))? {
        Response::Spawned(aid) => Ok(aid),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

/// deep=false = M1 轻量(SIGSTOP);deep=true = 协作深挂起(SIGUSR1+超时降级,spec §3.1/§3.2)
pub fn suspend(aid: Aid, deep: bool) -> Result<(), AbiError> {
    check(call(Request::Suspend { aid, deep }))
}
pub fn resume(aid: Aid) -> Result<(), AbiError> { check(call(Request::Resume { aid })) }
pub fn kill(aid: Aid) -> Result<(), AbiError> { check(call(Request::Kill { aid, tree: false })) }

/// 级联终止:该 agent 及全部活体后代(spec §3 TREE 标志)
pub fn kill_tree(aid: Aid) -> Result<(), AbiError> { check(call(Request::Kill { aid, tree: true })) }

pub fn wait(aid: Aid) -> Result<ExitStatus, AbiError> {
    match call(Request::Wait { aid })? {
        Response::Status(s) => Ok(s),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

pub fn info(aid: Aid) -> Result<AgentInfo, AbiError> {
    match call(Request::Info { aid })? {
        Response::Info(i) => Ok(i),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

pub fn list() -> Result<Vec<AgentInfo>, AbiError> {
    match call(Request::List)? {
        Response::List(v) => Ok(v),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

/// M10:读取托管 agent 的 stdout/stderr 日志尾部(tail_lines=0 默认取最近 100 行)
pub fn logs(aid: Aid, tail_lines: usize) -> Result<String, AbiError> {
    match call(Request::Logs { aid, tail_lines })? {
        Response::Logs(text) => Ok(text),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

/// agent 自查身份:读 RONGOS_AID(v0 单用户,信任环境;越权校验留待多用户阶段)
pub fn self_aid() -> Option<Aid> {
    std::env::var(ENV_AID).ok().and_then(|v| v.parse().ok())
}

/// agent 自身上报可恢复状态(spec §3 agent_checkpoint、§9 协作式检查点)。
/// 仅 Running 状态可调用;OS 只存取 payload,不解释内容。
pub fn checkpoint(payload: &[u8]) -> Result<(), AbiError> { checkpoint_inner(payload, false) }

/// 带暂停标记的 checkpoint:agentd 落盘 + 写 entry.toml 后终止本进程(SUSPENDED(DEEP))
pub fn checkpoint_suspend(payload: &[u8]) -> Result<(), AbiError> { checkpoint_inner(payload, true) }

fn checkpoint_inner(payload: &[u8], suspend: bool) -> Result<(), AbiError> {
    let aid = self_aid()
        .ok_or_else(|| AbiError::Io("RONGOS_AID 未注入:非 agent 进程不可 checkpoint".into()))?;
    check(call(Request::Checkpoint { aid, payload: payload.to_vec(), suspend }))
}

/// resume 后 agent 读取注入的 checkpoint 路径(spec §3.4:OS 只交付路径,状态语义归 agent)
pub fn checkpoint_path() -> Option<String> {
    std::env::var(abi::ENV_CHECKPOINT).ok().filter(|s| !s.is_empty())
}

/// LLM 单轮调用结果(spec M3b §3.1)
#[derive(Debug, PartialEq)]
pub struct LlmOutput {
    pub text: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// M10:LLM 多轮/tool-calling 调用结果
#[derive(Debug, PartialEq)]
pub struct LlmChatOutput {
    pub text: String,
    pub tool_calls: Vec<serde_json::Value>,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

/// M11:流式单块增量
#[derive(Debug, Clone, PartialEq)]
pub struct LlmStreamChunk {
    pub text_delta: String,
    pub tool_calls_delta: Vec<serde_json::Value>,
}

#[derive(Debug, PartialEq)]
pub enum LlmError {
    /// EAGAIN:token 预算耗尽,网关拒绝(agent 应 exit(EXIT_QUOTA))
    Quota,
    /// EPERM:无户头/SO_PEERCRED 不符
    Permission,
    /// ECANCELED(M11):调用被回调返回 false 或显式 llm_cancel 中止
    Cancelled,
    Io(String),
}

/// agent 的单轮模型出口(向后兼容 M3b)
pub fn llm_call(system: &str, prompt: &str, max_tokens: u32) -> Result<LlmOutput, LlmError> {
    let out = llm_chat_raw(system, prompt, Vec::new(), Vec::new(), None, max_tokens)?;
    Ok(LlmOutput { text: out.text, input_tokens: out.input_tokens, output_tokens: out.output_tokens })
}

/// M10:多轮 messages + tools(tool-calling) + 可选按请求模型覆盖
pub fn llm_chat(
    system: &str,
    messages: Vec<abi::LlmMessage>,
    tools: Vec<serde_json::Value>,
    model: Option<String>,
    max_tokens: u32,
) -> Result<LlmChatOutput, LlmError> {
    llm_chat_raw(system, "", messages, tools, model, max_tokens)
}

/// M11:流式多轮/tool-calling 调用(自动分配 request_id);on_chunk 返回 false 立即中断并取消
pub fn llm_chat_stream<F>(
    system: &str,
    messages: Vec<abi::LlmMessage>,
    tools: Vec<serde_json::Value>,
    model: Option<String>,
    max_tokens: u32,
    on_chunk: F,
) -> Result<LlmChatOutput, LlmError>
where
    F: FnMut(&LlmStreamChunk) -> bool,
{
    llm_chat_stream_with_id(next_request_id(), system, messages, tools, model, max_tokens, on_chunk)
}

/// M11:显式指定 request_id 的流式调用(便于另一线程调用 llm_cancel(request_id) 取消)
pub fn llm_chat_stream_with_id<F>(
    request_id: u64,
    system: &str,
    messages: Vec<abi::LlmMessage>,
    tools: Vec<serde_json::Value>,
    model: Option<String>,
    max_tokens: u32,
    mut on_chunk: F,
) -> Result<LlmChatOutput, LlmError>
where
    F: FnMut(&LlmStreamChunk) -> bool,
{
    install_suspend_handler();
    let aid = self_aid().ok_or_else(|| LlmError::Io("RONGOS_AID 未注入:非 agent 进程不可 llm_chat_stream".into()))?;
    let mut s = UnixStream::connect(abi::gateway_sock_path()).map_err(|e| LlmError::Io(e.to_string()))?;
    write_msg(
        &mut s,
        &GatewayRequest::LlmStream {
            aid,
            request_id,
            system: system.to_string(),
            prompt: String::new(),
            max_tokens,
            messages,
            tools,
            model,
        },
    )
    .map_err(|e| LlmError::Io(e.to_string()))?;
    loop {
        let resp: GatewayResponse = read_msg(&mut s).map_err(|e| LlmError::Io(e.to_string()))?;
        match resp {
            GatewayResponse::LlmChunk { text_delta, tool_calls_delta } => {
                let chunk = LlmStreamChunk { text_delta, tool_calls_delta };
                if !on_chunk(&chunk) {
                    let _ = s.shutdown(Shutdown::Both);
                    return Err(LlmError::Cancelled);
                }
            }
            GatewayResponse::LlmDone { text, input_tokens, output_tokens, tool_calls, cancelled } => {
                if cancelled {
                    return Err(LlmError::Cancelled);
                }
                return Ok(LlmChatOutput { text, tool_calls, input_tokens, output_tokens });
            }
            GatewayResponse::Err { code, message } => {
                return Err(match code {
                    abi::EAGAIN => LlmError::Quota,
                    abi::EPERM => LlmError::Permission,
                    abi::ECANCELED => LlmError::Cancelled,
                    _ => LlmError::Io(message),
                });
            }
            _ => return Err(LlmError::Io("unexpected gateway stream response".into())),
        }
    }
}

/// M11:向 gateway 显式发送取消指令(终止本 aid 指定 request_id 的在途流式推理)
pub fn llm_cancel(request_id: u64) -> Result<(), LlmError> {
    install_suspend_handler();
    let aid = self_aid().ok_or_else(|| LlmError::Io("RONGOS_AID 未注入:非 agent 进程不可 llm_cancel".into()))?;
    let mut s = UnixStream::connect(abi::gateway_sock_path()).map_err(|e| LlmError::Io(e.to_string()))?;
    write_msg(&mut s, &GatewayRequest::Cancel { aid, request_id }).map_err(|e| LlmError::Io(e.to_string()))?;
    let resp: GatewayResponse = read_msg(&mut s).map_err(|e| LlmError::Io(e.to_string()))?;
    match resp {
        GatewayResponse::Ok => Ok(()),
        GatewayResponse::Err { code, message } => Err(match code {
            abi::EAGAIN => LlmError::Quota,
            abi::EPERM => LlmError::Permission,
            abi::ECANCELED => LlmError::Cancelled,
            _ => LlmError::Io(message),
        }),
        _ => Err(LlmError::Io("unexpected gateway cancel response".into())),
    }
}

fn llm_chat_raw(
    system: &str,
    prompt: &str,
    messages: Vec<abi::LlmMessage>,
    tools: Vec<serde_json::Value>,
    model: Option<String>,
    max_tokens: u32,
) -> Result<LlmChatOutput, LlmError> {
    install_suspend_handler();
    let aid = self_aid().ok_or_else(|| LlmError::Io("RONGOS_AID 未注入:非 agent 进程不可 llm_call".into()))?;
    let mut s = UnixStream::connect(abi::gateway_sock_path()).map_err(|e| LlmError::Io(e.to_string()))?;
    write_msg(&mut s, &GatewayRequest::LlmCall {
        aid,
        system: system.to_string(),
        prompt: prompt.to_string(),
        max_tokens,
        messages,
        tools,
        model,
    }).map_err(|e| LlmError::Io(e.to_string()))?;
    let resp: GatewayResponse = read_msg(&mut s).map_err(|e| LlmError::Io(e.to_string()))?;
    match resp {
        GatewayResponse::LlmResult { ok: true, text, input_tokens, output_tokens, tool_calls } => {
            Ok(LlmChatOutput { text, tool_calls, input_tokens, output_tokens })
        }
        GatewayResponse::Err { code, message } => match code {
            abi::EAGAIN => Err(LlmError::Quota),
            abi::EPERM => Err(LlmError::Permission),
            _ => Err(LlmError::Io(message)),
        },
        _ => Err(LlmError::Io("unexpected gateway response".into())),
    }
}

fn check(r: Result<Response, AbiError>) -> Result<(), AbiError> {
    match r? {
        Response::Ok => Ok(()),
        Response::Err { code, message } => Err(err_from(code, message)),
        _ => Err(unexpected()),
    }
}

fn err_from(code: u16, message: String) -> AbiError {
    match code {
        abi::EAGAIN => AbiError::Again,
        abi::ESRCH => AbiError::NoSuchAgent,
        abi::EPERM => AbiError::Permission,
        abi::EINVAL => AbiError::Invalid,
        _ => AbiError::Io(message),
    }
}

fn unexpected() -> AbiError {
    AbiError::Io("unexpected response".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// fake-server 测试都要写进程级环境变量(RONGOS_SOCK/RONGOS_AID)再发起调用;
    /// cargo 默认并行跑测试,两个测试的窗口重叠会互串 socket。此锁把窗口串行化。
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn err_from_maps_all_errnos() {
        assert_eq!(err_from(abi::EPERM, String::new()), AbiError::Permission);
        assert_eq!(err_from(abi::ESRCH, String::new()), AbiError::NoSuchAgent);
        assert_eq!(err_from(abi::EAGAIN, String::new()), AbiError::Again);
        assert_eq!(err_from(abi::EINVAL, String::new()), AbiError::Invalid);
        // 其他 errno 一律落 Io 且保留原始 message
        assert_eq!(err_from(0, "x".into()), AbiError::Io("x".into()));
        assert_eq!(err_from(2, "y".into()), AbiError::Io("y".into()));
        assert_eq!(err_from(999, "z".into()), AbiError::Io("z".into()));
    }

    #[test]
    fn list_via_fake_server() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::List));
            abi::write_msg(&mut c, &abi::Response::List(vec![abi::AgentInfo {
                aid: 7, parent: 0, name: "x".into(), state: abi::AgentState::Running,
                quota: abi::Quota::default(), pid: Some(42), exit: None,
                labels: std::collections::BTreeMap::new(),
            }])).unwrap();
        });
        let got = list().unwrap();
        h.join().unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].aid, 7);
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_sends_aid_and_payload() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-ckpt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::Checkpoint { aid: 5, suspend: false, ref payload } if payload == b"state"), "{req:?}");
            abi::write_msg(&mut c, &abi::Response::Ok).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "5");
        checkpoint(b"state").unwrap();
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suspend_deep_and_checkpoint_suspend_wire_format() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-m3a-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::Suspend { aid: 6, deep: true }), "{req:?}");
            abi::write_msg(&mut c, &abi::Response::Ok).unwrap();
            let (mut c2, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c2).unwrap();
            assert!(matches!(req, abi::Request::Checkpoint { aid: 6, suspend: true, ref payload } if payload == b"deep"), "{req:?}");
            abi::write_msg(&mut c2, &abi::Response::Ok).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "6");
        suspend(6, true).unwrap();
        checkpoint_suspend(b"deep").unwrap();
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn suspend_requested_flag_and_checkpoint_path() {
        // 标志初值 false;checkpoint_path 读 RONGOS_CHECKPOINT
        assert!(!suspend_requested());
        std::env::set_var(abi::ENV_CHECKPOINT, "/var/lib/rongos/agents/1/checkpoint");
        assert_eq!(checkpoint_path().as_deref(), Some("/var/lib/rongos/agents/1/checkpoint"));
        std::env::remove_var(abi::ENV_CHECKPOINT);
        assert!(checkpoint_path().is_none());
    }

    #[test]
    fn llm_call_wire_format_and_quota_mapping() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-llm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("gw.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_GATEWAY_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            // 第一连:成功调用(aid 从 RONGOS_AID 自取)
            let (mut c, _) = l.accept().unwrap();
            let req: abi::GatewayRequest = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::GatewayRequest::LlmCall { aid: 8, max_tokens: 32, ref system, ref prompt, .. }
                if system == "sys" && prompt == "hi"), "{req:?}");
            abi::write_msg(&mut c, &abi::GatewayResponse::LlmResult {
                ok: true, text: "reply".into(), input_tokens: 10, output_tokens: 2, tool_calls: vec![],
            }).unwrap();
            // 第二连:EAGAIN → Quota
            let (mut c, _) = l.accept().unwrap();
            let _ = abi::read_msg::<abi::GatewayRequest>(&mut c).unwrap();
            abi::write_msg(&mut c, &abi::GatewayResponse::Err { code: abi::EAGAIN, message: "quota exceeded".into() }).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "8");
        let out = llm_call("sys", "hi", 32).unwrap();
        assert_eq!((out.text.as_str(), out.input_tokens, out.output_tokens), ("reply", 10, 2));
        assert_eq!(llm_call("sys", "hi", 32), Err(LlmError::Quota));
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_GATEWAY_SOCK");
        // 无网关诚实失败(spec §5 场景④的单元等价):连接失败必须落 Io,绝不冒充 Quota
        std::env::set_var(abi::ENV_AID, "8");
        assert!(matches!(llm_call("s", "p", 8), Err(LlmError::Io(_))));
        std::env::remove_var(abi::ENV_AID);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn llm_chat_and_logs_wire_format() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-m10-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. llm_chat 多轮 messages + tools + model + tool_calls
        let gw_sock = dir.join("gw.sock");
        let _ = std::fs::remove_file(&gw_sock);
        std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
        let gl = std::os::unix::net::UnixListener::bind(&gw_sock).unwrap();
        let gh = std::thread::spawn(move || {
            let (mut c, _) = gl.accept().unwrap();
            let req: abi::GatewayRequest = abi::read_msg(&mut c).unwrap();
            assert!(matches!(
                req,
                abi::GatewayRequest::LlmCall { aid: 9, max_tokens: 128, ref messages, ref tools, ref model, .. }
                if messages.len() == 2 && tools.len() == 1 && model.as_deref() == Some("claude-sonnet-5-5")
            ));
            abi::write_msg(&mut c, &abi::GatewayResponse::LlmResult {
                ok: true,
                text: "calling tool".into(),
                input_tokens: 40,
                output_tokens: 15,
                tool_calls: vec![serde_json::json!({"type": "tool_use", "name": "get_time"})],
            }).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "9");
        let out = llm_chat(
            "sys",
            vec![
                abi::LlmMessage { role: "user".into(), content: serde_json::json!("hi") },
                abi::LlmMessage { role: "assistant".into(), content: serde_json::json!("hello") },
            ],
            vec![serde_json::json!({"name": "get_time"})],
            Some("claude-sonnet-5-5".into()),
            128,
        ).unwrap();
        gh.join().unwrap();
        assert_eq!((out.text.as_str(), out.input_tokens, out.output_tokens, out.tool_calls.len()), ("calling tool", 40, 15, 1));
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_GATEWAY_SOCK");

        // 2. logs(aid, tail_lines) 正常返回与 EPERM 映射
        let sock = dir.join("agentd.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let al = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let ah = std::thread::spawn(move || {
            let (mut c, _) = al.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::Logs { aid: 4, tail_lines: 20 }));
            abi::write_msg(&mut c, &abi::Response::Logs("line1\n".into())).unwrap();

            let (mut c2, _) = al.accept().unwrap();
            let _ = abi::read_msg::<abi::Request>(&mut c2).unwrap();
            abi::write_msg(&mut c2, &abi::Response::Err { code: abi::EPERM, message: "denied".into() }).unwrap();
        });
        assert_eq!(logs(4, 20).unwrap(), "line1\n");
        assert_eq!(logs(5, 10), Err(AbiError::Permission));
        ah.join().unwrap();
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn llm_stream_and_cancel_wire_format() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("librongos-m11-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let gw_sock = dir.join("gw.sock");
        let _ = std::fs::remove_file(&gw_sock);
        std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
        let gl = std::os::unix::net::UnixListener::bind(&gw_sock).unwrap();

        let gh = std::thread::spawn(move || {
            // 1. 正常流式返回 2 块 + LlmDone
            let (mut c1, _) = gl.accept().unwrap();
            let req: abi::GatewayRequest = abi::read_msg(&mut c1).unwrap();
            assert!(matches!(req, abi::GatewayRequest::LlmStream { aid: 11, request_id: 1001, .. }));
            abi::write_msg(&mut c1, &abi::GatewayResponse::LlmChunk { text_delta: "hel".into(), tool_calls_delta: vec![] }).unwrap();
            abi::write_msg(&mut c1, &abi::GatewayResponse::LlmChunk { text_delta: "lo".into(), tool_calls_delta: vec![] }).unwrap();
            abi::write_msg(&mut c1, &abi::GatewayResponse::LlmDone {
                text: "hello".into(), input_tokens: 12, output_tokens: 4, tool_calls: vec![], cancelled: false,
            }).unwrap();

            // 2. 回调返回 false 中止
            let (mut c2, _) = gl.accept().unwrap();
            let _ = abi::read_msg::<abi::GatewayRequest>(&mut c2).unwrap();
            abi::write_msg(&mut c2, &abi::GatewayResponse::LlmChunk { text_delta: "stop".into(), tool_calls_delta: vec![] }).unwrap();

            // 3. 显式 Cancel 请求
            let (mut c3, _) = gl.accept().unwrap();
            let req3: abi::GatewayRequest = abi::read_msg(&mut c3).unwrap();
            assert!(matches!(req3, abi::GatewayRequest::Cancel { aid: 11, request_id: 1001 }));
            abi::write_msg(&mut c3, &abi::GatewayResponse::Ok).unwrap();
        });

        std::env::set_var(abi::ENV_AID, "11");
        let mut deltas = Vec::new();
        let out = llm_chat_stream_with_id(
            1001,
            "sys",
            vec![abi::LlmMessage { role: "user".into(), content: serde_json::json!("hi") }],
            vec![],
            None,
            64,
            |ch| {
                deltas.push(ch.text_delta.clone());
                true
            },
        )
        .unwrap();
        assert_eq!(deltas, vec!["hel", "lo"]);
        assert_eq!((out.text.as_str(), out.input_tokens, out.output_tokens), ("hello", 12, 4));

        let err = llm_chat_stream("sys", vec![], vec![], None, 64, |_| false);
        assert_eq!(err, Err(LlmError::Cancelled));

        llm_cancel(1001).unwrap();
        gh.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_GATEWAY_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
