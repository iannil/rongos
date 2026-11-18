//! ABI shim:函数签名与未来系统调用一致,内部经 UDS 调 agentd。
//! 换真内核 API 时,调用方代码零改动。

pub use abi::{ENV_AID, SOCK_PATH};

use abi::{read_msg, write_msg, sock_path, Aid, AgentInfo, AgentSpec, ExitStatus, Request, Response};
use std::os::unix::net::UnixStream;

#[derive(Debug, PartialEq)]
pub enum AbiError {
    Again,       // EAGAIN:配额拒绝
    NoSuchAgent, // ESRCH
    Permission,  // EPERM
    Invalid,     // EINVAL
    Io(String),
}

pub fn call(req: Request) -> Result<Response, AbiError> {
    let mut s = UnixStream::connect(sock_path()).map_err(|e| AbiError::Io(e.to_string()))?;
    write_msg(&mut s, &req).map_err(|e| AbiError::Io(e.to_string()))?;
    let resp: Response = read_msg(&mut s).map_err(|e| AbiError::Io(e.to_string()))?;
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

pub fn suspend(aid: Aid) -> Result<(), AbiError> { check(call(Request::Suspend { aid })) }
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

/// agent 自查身份:读 RONGOS_AID(v0 单用户,信任环境;越权校验留待多用户阶段)
pub fn self_aid() -> Option<Aid> {
    std::env::var(ENV_AID).ok().and_then(|v| v.parse().ok())
}

/// agent 自身上报可恢复状态(spec §3 agent_checkpoint、§9 协作式检查点)。
/// 仅 Running 状态可调用;OS 只存取 payload,不解释内容。
pub fn checkpoint(payload: &[u8]) -> Result<(), AbiError> {
    let aid = self_aid()
        .ok_or_else(|| AbiError::Io("RONGOS_AID 未注入:非 agent 进程不可 checkpoint".into()))?;
    check(call(Request::Checkpoint { aid, payload: payload.to_vec() }))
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
        let _g = ENV_LOCK.lock().unwrap();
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
        let _g = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("librongos-ckpt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        let _ = std::fs::remove_file(&sock);
        std::env::set_var("RONGOS_SOCK", &sock);
        let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let h = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let req: abi::Request = abi::read_msg(&mut c).unwrap();
            assert!(matches!(req, abi::Request::Checkpoint { aid: 5, ref payload } if payload == b"state"), "{req:?}");
            abi::write_msg(&mut c, &abi::Response::Ok).unwrap();
        });
        std::env::set_var(abi::ENV_AID, "5");
        checkpoint(b"state").unwrap();
        h.join().unwrap();
        std::env::remove_var(abi::ENV_AID);
        std::env::remove_var("RONGOS_SOCK");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
