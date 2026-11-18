//! rongos ABI v0 —— 未来系统调用的契约。
//! 当前经 librongos → UDS → agentd 模拟;内核化后本文件的函数签名即 syscall 原型。

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};

pub type Aid = u32;

/// errno 对齐(未来内核语义)
pub const EPERM: u16 = 1;
pub const ESRCH: u16 = 3;
pub const EAGAIN: u16 = 11;
pub const EINVAL: u16 = 22;

/// agentd 的 UDS 服务地址
pub const SOCK_PATH: &str = "/run/rongos/agentd.sock";
/// spawn 时注入 agent 进程的环境变量:其 aid
pub const ENV_AID: &str = "RONGOS_AID";

/// 可被环境变量覆盖的服务地址(测试注入用)
pub fn sock_path() -> String {
    std::env::var("RONGOS_SOCK").unwrap_or_else(|_| SOCK_PATH.to_string())
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    /// 每秒可用的 CPU 毫秒数(带宽);1000 = 整核;0 = 未指定
    pub cpu_ms: u32,
    /// 内存上限字节;超限由 cgroup OOM 终止;0 = 未指定
    pub mem_bytes: u64,
    /// 墙钟预算毫秒,自 spawn 起算;0 = 不限时
    pub wall_ms: u64,
}

impl Default for Quota {
    fn default() -> Self {
        Self { cpu_ms: 1000, mem_bytes: 256 * 1024 * 1024, wall_ms: 0 }
    }
}

impl Quota {
    /// 全 0 哨兵:表示调用方未指定任何配额,由 agentd 与 manifest 默认合并
    pub fn unspecified() -> Self {
        Self { cpu_ms: 0, mem_bytes: 0, wall_ms: 0 }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AgentSpec {
    pub bundle_path: String,
    /// 父 agent;0 = 挂靠 init(M1 恒为 0,父子语义 M2 启用)
    pub parent: Aid,
    pub quota: Quota,
    /// 继承父配额/内存(M2)
    pub inherit: bool,
    /// 优先级,v0 仅记账
    pub priority: i32,
    /// 传给入口可执行文件的参数
    pub args: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    New,
    Running,
    Suspended,
    Zombie,
    Dead,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    Normal,
    WallClockExceeded,
    OomKilled,
    Other,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitStatus {
    pub code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: ExitReason,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AgentInfo {
    pub aid: Aid,
    pub parent: Aid,
    pub name: String,
    pub state: AgentState,
    pub quota: Quota,
    pub pid: Option<u32>,
    pub exit: Option<ExitStatus>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Request {
    Spawn(AgentSpec),
    Suspend { aid: Aid },
    Resume { aid: Aid },
    Kill { aid: Aid },
    Wait { aid: Aid },
    Info { aid: Aid },
    List,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Response {
    Spawned(Aid),
    Info(AgentInfo),
    List(Vec<AgentInfo>),
    Status(ExitStatus),
    Ok,
    Err { code: u16, message: String },
}

/// 帧格式:4 字节小端长度 + serde_json 正文(abi 与 agentd 共用)
pub fn write_msg<T: Serialize>(w: &mut impl Write, v: &T) -> std::io::Result<()> {
    let body = serde_json::to_vec(v).map_err(std::io::Error::other)?;
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(&body)
}

pub fn read_msg<T: for<'de> Deserialize<'de>>(r: &mut impl Read) -> std::io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    serde_json::from_slice(&body).map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_response_roundtrip() {
        let req = Request::Spawn(AgentSpec {
            bundle_path: "/agents/echo".into(),
            parent: 0,
            quota: Quota::unspecified(),
            inherit: false,
            priority: 0,
            args: vec!["hi".into()],
        });
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Spawn(ref s) if s.bundle_path == "/agents/echo" && s.args == vec!["hi".to_string()]));
    }

    #[test]
    fn quota_default_and_unspecified() {
        let d = Quota::default();
        assert_eq!(d.cpu_ms, 1000);
        assert_eq!(d.mem_bytes, 256 * 1024 * 1024);
        assert_eq!(d.wall_ms, 0);
        let u = Quota::unspecified();
        assert_eq!((u.cpu_ms, u.mem_bytes, u.wall_ms), (0, 0, 0));
    }
}
