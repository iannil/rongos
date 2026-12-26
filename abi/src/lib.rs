//! rongos ABI v0 —— 未来系统调用的契约。
//! 当前经 librongos → UDS → agentd 模拟;内核化后本文件的函数签名即 syscall 原型。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};

pub mod sha256;

pub type Aid = u32;

/// errno 对齐(未来内核语义)
pub const EPERM: u16 = 1;
pub const ESRCH: u16 = 3;
pub const EIO: u16 = 5;
pub const EAGAIN: u16 = 11;
pub const EINVAL: u16 = 22;
/// M11:操作已取消(Linux ECANCELED=125)
pub const ECANCELED: u16 = 125;

/// gateway UDS 服务地址(M3b;agentd 平级 daemon,init watch 循环拉起)
pub const GATEWAY_SOCK_PATH: &str = "/run/rongos/gateway.sock";
/// agent 自愿退出码 = token 预算耗尽(agentd 映射 ExitReason::QuotaExceeded)
pub const EXIT_QUOTA: i32 = 3;

/// 可被环境变量覆盖的网关地址(测试注入用,与 sock_path 同构)
pub fn gateway_sock_path() -> String {
    std::env::var("RONGOS_GATEWAY_SOCK").unwrap_or_else(|_| GATEWAY_SOCK_PATH.to_string())
}

/// agentd 的 UDS 服务地址
pub const SOCK_PATH: &str = "/run/rongos/agentd.sock";
/// spawn 时注入 agent 进程的环境变量:其 aid
pub const ENV_AID: &str = "RONGOS_AID";
/// resume 时注入 agent 进程的环境变量:checkpoint 文件绝对路径(agent 自行恢复语义)
pub const ENV_CHECKPOINT: &str = "RONGOS_CHECKPOINT";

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
    /// token 预算(M3b):按 aid 在推理网关记账;0 = 不限
    #[serde(default)]
    pub tokens: u64,
    /// 最大进程/线程数(M6,cgroup pids.max,防 fork bomb);0 = 不限
    #[serde(default)]
    pub pids_max: u32,
    /// 状态/检查点目录磁盘上限字节(M6);0 = 不限
    #[serde(default)]
    pub disk_bytes: u64,
}

impl Default for Quota {
    fn default() -> Self {
        Self {
            cpu_ms: 1000,
            mem_bytes: 256 * 1024 * 1024,
            wall_ms: 0,
            tokens: 0,
            pids_max: 0,
            disk_bytes: 0,
        }
    }
}

impl Quota {
    /// 全 0 哨兵:表示调用方未指定任何配额,由 agentd 与 manifest 默认合并
    pub fn unspecified() -> Self {
        Self { cpu_ms: 0, mem_bytes: 0, wall_ms: 0, tokens: 0, pids_max: 0, disk_bytes: 0 }
    }
}

/// A1:Agent 元数据标签与只读挂载约束上限
pub const MAX_LABELS: usize = 16;
pub const MAX_LABEL_KEY_LEN: usize = 32;
pub const MAX_LABEL_VAL_LEN: usize = 128;
pub const MAX_RO_MOUNTS: usize = 8;

/// 校验 labels 合法性,防止 /proc 键值视图注入或审计日志折行破坏。
pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), String> {
    if labels.len() > MAX_LABELS {
        return Err(format!("labels 数量超限: {} > {MAX_LABELS}", labels.len()));
    }
    for (k, v) in labels {
        if k.is_empty() || k.len() > MAX_LABEL_KEY_LEN {
            return Err(format!("非法 label 键长度: {k:?}"));
        }
        if !k
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
        {
            return Err(format!("非法 label 键字符(仅允许 [a-z0-9_.-]): {k:?}"));
        }
        if v.len() > MAX_LABEL_VAL_LEN {
            return Err(format!("label {k} 值长度超限: {} > {MAX_LABEL_VAL_LEN}", v.len()));
        }
        if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(format!("label {k} 值包含非法控制字符"));
        }
    }
    Ok(())
}

/// A1:受控只读挂载声明(由 agentd 在 CLONE_NEWNS 内以 MS_BIND + MS_RDONLY 执行)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MountSpec {
    /// 宿主机共享资源路径(必须位于 RONGOS_SHARED_ROOT 内)
    pub source: String,
    /// 沙箱内挂载点(必须位于 /mnt/rongos/ 前缀内)
    pub target: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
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
    /// A1:应用层元数据标签(如 rongos.space / rongos.stage / rongos.role),透传至 /proc、审计与 gateway
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// A1:受控只读绑定挂载列表(共享资源库/构件库零拷贝只读挂载)
    #[serde(default)]
    pub ro_mounts: Vec<MountSpec>,
}

/// Presence can only tighten admission. No value permits bypassing registration.
pub const REQUIRE_METERED_REGISTRATION: &str = "rongos.meter.required";

impl AgentSpec {
    /// Require an acknowledged managed registration before launch. This is a
    /// normal bounded label, not an authorization or a gateway credential.
    pub fn require_metered_registration(&mut self) {
        self.labels.insert(REQUIRE_METERED_REGISTRATION.into(), "1".into());
    }
}

/// agent 的生命周期状态
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    New,
    Running,
    /// deep=true=DEEP 档:状态已落盘、进程已终止;deep=false=SIGSTOP 冻结
    Suspended {
        deep: bool,
    },
    Zombie,
    Dead,
}

/// 显示口径(spec M3a §3.5 字面):SUSPENDED 档带 deep 标记,其余沿用 Debug 拼写。
/// 单一事实源——agsh 与 procexport 均经 Display,措辞漂移结构上不可能(M3b polish 收口)。
impl std::fmt::Display for AgentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentState::Suspended { deep: true } => write!(f, "SUSPENDED deep=1"),
            AgentState::Suspended { deep: false } => write!(f, "SUSPENDED"),
            other => write!(f, "{other:?}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitReason {
    Normal,
    WallClockExceeded,
    OomKilled,
    /// 级联终止(tree kill)中的后代受害者;树根本身仍是 Other
    ParentKilled,
    /// agent 自愿退出码 3(EXIT_QUOTA)= token 预算耗尽(spec M3b §3.3;
    /// "agent 标记 QUOTA_EXCEEDED 终止"的 OS 化:reason 判定权在 agentd)
    QuotaExceeded,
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
    /// A1:透传的元数据标签
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Request {
    Spawn(AgentSpec),
    Suspend {
        aid: Aid,
        /// deep=true 协作式深挂起;false=M1 轻量 SIGSTOP
        #[serde(default)]
        deep: bool,
    },
    Resume { aid: Aid },
    /// tree=true 时级联终止该 agent 及全部活体后代(spec §3 TREE 标志)
    Kill { aid: Aid, tree: bool },
    /// agent 自身上报可恢复状态(spec §3 agent_checkpoint;OS 不解释 payload)
    Checkpoint {
        aid: Aid,
        payload: Vec<u8>,
        /// suspend=true 携带深挂起请求,agentd 落盘后终止该进程
        #[serde(default)]
        suspend: bool,
    },
    Wait { aid: Aid },
    Info { aid: Aid },
    List,
    /// M10:读取托管 agent 采集的 stdout/stderr 日志尾部
    Logs {
        aid: Aid,
        #[serde(default)]
        tail_lines: usize,
    },
}

/// M10:多轮对话消息(content 支持纯文本或 Anthropic/OpenAI tool_use/tool_result 块)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LlmMessage {
    pub role: String,
    pub content: serde_json::Value,
}

/// gateway UDS 帧协议(M3b §3.1 + M10 多轮/tools/按请求模型路由 + M11 流式/取消;向后兼容旧帧)。
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum GatewayRequest {
    /// spawn/adopt 后开户:declared 为解析后的声明值(0=不限);幂等(已有户头不覆盖)
    Register {
        aid: Aid,
        parent: Aid,
        declared: u64,
        /// A1:透传标签,用于按空间/项目/角色归集 token 消耗
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    /// 直杀/树杀/wall 超时后注销(fire-and-forget;残户无害,aid 单调不复用)
    Unregister { aid: Aid },
    /// 普通进程已由 agentd 回收，或启动已明确失败。仅受管计量使用，旧账本保留历史余额。
    AgentExited { aid: Aid },
    /// LLM 调用:余额≤0 拒绝(EAGAIN);响应后按 usage 扣账。
    /// M10:messages 非空时走多轮消息列表,否则退回单轮 prompt;tools/model 均可选。
    LlmCall {
        aid: Aid,
        system: String,
        prompt: String,
        max_tokens: u32,
        #[serde(default)]
        messages: Vec<LlmMessage>,
        #[serde(default)]
        tools: Vec<serde_json::Value>,
        #[serde(default)]
        model: Option<String>,
    },
    /// M11:流式 LLM 调用(SSE 逐块返回 LlmChunk*,末尾 LlmDone 或 Err)
    LlmStream {
        aid: Aid,
        request_id: u64,
        system: String,
        prompt: String,
        max_tokens: u32,
        #[serde(default)]
        messages: Vec<LlmMessage>,
        #[serde(default)]
        tools: Vec<serde_json::Value>,
        #[serde(default)]
        model: Option<String>,
    },
    /// M11:取消在途流式 LLM 调用(经 SO_PEERCRED 校验仅允许本 aid 或同权限运维取消)
    Cancel {
        aid: Aid,
        request_id: u64,
    },
    /// 15.2:Embedding 调用(OpenAI 兼容 /embeddings);inputs 1..=64 条,每条非空且 <=8192 字节,
    /// dimensions 若给必须 1..=8192,max_tokens 1..=1_000_000 作为预扣上限;model 缺省用 Config.embedding_model。
    Embedding {
        aid: Aid,
        #[serde(default)]
        model: Option<String>,
        inputs: Vec<String>,
        #[serde(default)]
        dimensions: Option<u32>,
        max_tokens: u32,
    },
    /// 15.3 / 8.09:读取网关当前生效配置的无密钥快照(托管 agent 被拒;默认仅非托管 root 可查)
    RouteStatus,
}

/// Returned only to the trusted registrar. A fresh nonce distinguishes even
/// separately provisioned ledgers with identical grant and sequence numbers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExitReceipt {
    pub aid: Aid,
    pub gateway_uid: u32,
    pub generation: u64,
    pub epoch: u64,
    pub period: String,
    pub instance: u64,
    pub nonce: [u8; 16],
}

/// The extra Register field is ignored by old gateways. Existing Register
/// callers omit it and always receive the original Ok/Err contract.
#[derive(Serialize, Deserialize)]
pub enum GatewayLifecycle {
    Register {
        aid: Aid,
        parent: Aid,
        declared: u64,
        labels: BTreeMap<String, String>,
        exit_receipt: bool,
    },
    /// Existing account must still be open and bound to this exact instance.
    VerifyRegistration(ExitReceipt),
    AgentExitedBound(ExitReceipt),
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum GatewayResponse {
    Registered(ExitReceipt),
    /// 成功结果(M10 新增可选 tool_calls 列表,向后兼容旧消费方)
    LlmResult {
        ok: bool,
        text: String,
        input_tokens: u64,
        output_tokens: u64,
        #[serde(default)]
        tool_calls: Vec<serde_json::Value>,
    },
    /// M11:流式增量帧(零个或多个,随后必有 LlmDone 或 Err 收尾)
    LlmChunk {
        text_delta: String,
        #[serde(default)]
        tool_calls_delta: Vec<serde_json::Value>,
    },
    /// M11:流式完成/取消收尾帧
    LlmDone {
        text: String,
        input_tokens: u64,
        output_tokens: u64,
        #[serde(default)]
        tool_calls: Vec<serde_json::Value>,
        #[serde(default)]
        cancelled: bool,
    },
    Ok,
    Err { code: u16, message: String },
    /// 15.2:Embedding 结果;input_tokens 为已结算 usage token(未知用量时为 0),
    /// reconciliation_id 为未知用量已登记待对账的编号。
    EmbeddingResult {
        ok: bool,
        vectors: Vec<Vec<f32>>,
        dimensions: u32,
        input_tokens: u64,
        #[serde(default)]
        reconciliation_id: Option<u64>,
    },
    /// 15.3 / 8.09:网关当前生效配置的无密钥快照(不含 api_key 内容与上游 URL)
    RouteStatus {
        route: String,
        provider: String,
        model: String,
        remote_configured: bool,
        api_key_present: bool,
        local_configured: bool,
        embedding_configured: bool,
        model_aliased: bool,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Response {
    Spawned(Aid),
    Info(AgentInfo),
    List(Vec<AgentInfo>),
    Status(ExitStatus),
    Logs(String),
    Ok,
    Err { code: u16, message: String },
}

/// 单帧长度上限(含最大 checkpoint payload)。read_msg 在读正文前拒绝,
/// 防恶意长度前缀触发无界分配(终审 triage:defer-M2 加固)。
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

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
    if len > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("帧超限: {len} > {MAX_FRAME_BYTES}"),
        ));
    }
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
            labels: BTreeMap::new(),
            ro_mounts: vec![],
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

    #[test]
    fn kill_tree_and_checkpoint_roundtrip() {
        let req = Request::Kill { aid: 7, tree: true };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Kill { aid: 7, tree: true }));

        let req = Request::Checkpoint { aid: 3, payload: b"ckpt-1".to_vec(), suspend: false };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Checkpoint { aid: 3, suspend: false, ref payload } if payload == &b"ckpt-1".to_vec()));
    }

    #[test]
    fn read_msg_rejects_oversized_frame() {
        // 长度前缀声称 16MiB+1:必须在读正文前拒绝,不得分配
        let mut buf = (MAX_FRAME_BYTES as u32 + 1).to_le_bytes().to_vec();
        buf.extend_from_slice(b"junk");
        let err = read_msg::<Request>(&mut buf.as_slice()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn v02_suspend_and_checkpoint_fields_roundtrip() {
        let req = Request::Suspend { aid: 4, deep: true };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Suspend { aid: 4, deep: true }));

        let req = Request::Checkpoint { aid: 3, payload: b"p".to_vec(), suspend: true };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, Request::Checkpoint { aid: 3, suspend: true, .. }));

        // v0.2 向后兼容:旧帧(无新字段)必须仍可反序列化(serde 缺省 false)
        let legacy = br#"{"Suspend":{"aid":4}}"#;
        let back: Request = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(back, Request::Suspend { aid: 4, deep: false }), "旧帧 deep 缺省 false: {back:?}");
        let legacy = br#"{"Checkpoint":{"aid":3,"payload":[112]}}"#;
        let back: Request = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(back, Request::Checkpoint { aid: 3, suspend: false, .. }), "旧帧 suspend 缺省 false: {back:?}");

        assert_ne!(
            AgentState::Suspended { deep: true },
            AgentState::Suspended { deep: false },
            "深浅两档是不同状态"
        );
    }

    #[test]
    fn v03_gateway_contract_and_quota_tokens() {
        // GatewayRequest/Response 帧往返(含 M10 messages/tools/model/tool_calls)
        let req = GatewayRequest::LlmCall {
            aid: 2, system: "s".into(), prompt: "p".into(), max_tokens: 64,
            messages: vec![LlmMessage { role: "user".into(), content: serde_json::json!("hi") }],
            tools: vec![serde_json::json!({"name": "get_time"})],
            model: Some("claude-sonnet-5-5".into()),
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::LlmCall { aid: 2, max_tokens: 64, ref messages, ref tools, ref model, .. }
            if messages.len() == 1 && tools.len() == 1 && model.as_deref() == Some("claude-sonnet-5-5")));

        // v0.3 旧帧(无 messages/tools/model)向后兼容反序列化
        let legacy_call = br#"{"LlmCall":{"aid":2,"system":"s","prompt":"p","max_tokens":32}}"#;
        let back: GatewayRequest = serde_json::from_slice(legacy_call).unwrap();
        assert!(matches!(back, GatewayRequest::LlmCall { aid: 2, ref messages, ref tools, model: None, .. }
            if messages.is_empty() && tools.is_empty()));

        let resp = GatewayResponse::LlmResult {
            ok: true, text: "t".into(), input_tokens: 100, output_tokens: 20,
            tool_calls: vec![serde_json::json!({"type": "tool_use", "name": "get_time"})],
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &resp).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayResponse::LlmResult { ok: true, input_tokens: 100, output_tokens: 20, ref tool_calls, .. } if tool_calls.len() == 1));

        // Register 帧
        let mut buf = Vec::new();
        write_msg(&mut buf, &GatewayRequest::Register { aid: 3, parent: 0, declared: 130, labels: BTreeMap::new() }).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::Register { aid: 3, parent: 0, declared: 130, ref labels } if labels.is_empty()));

        // Quota.tokens serde default:v0.2 旧帧(无 tokens)必须仍可反序列化且缺省 0
        let legacy = br#"{"cpu_ms":500,"mem_bytes":1024,"wall_ms":0}"#;
        let q: Quota = serde_json::from_slice(legacy).unwrap();
        assert_eq!(q.tokens, 0, "旧帧 tokens 缺省 0(=不限)");
        let mut buf = Vec::new();
        write_msg(&mut buf, &Quota { cpu_ms: 1, mem_bytes: 2, wall_ms: 3, tokens: 130, pids_max: 64, disk_bytes: 4096 }).unwrap();
        let back: Quota = read_msg(&mut buf.as_slice()).unwrap();
        assert_eq!(back.tokens, 130);
        assert_eq!(back.pids_max, 64);
        assert_eq!(back.disk_bytes, 4096);
        assert_eq!((q.pids_max, q.disk_bytes), (0, 0), "旧帧 pids_max/disk_bytes 缺省 0(=不限)");

        // QuotaExceeded 变体:同镜像耦合(无 wire 兼容承诺,M3a Suspended{deep} 同性质)
        let st = ExitStatus { code: Some(3), signal: None, reason: ExitReason::QuotaExceeded };
        let mut buf = Vec::new();
        write_msg(&mut buf, &st).unwrap();
        let back: ExitStatus = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back.reason, ExitReason::QuotaExceeded));
        assert_eq!(EXIT_QUOTA, 3);
    }

    #[test]
    fn m11_stream_and_cancel_frames_roundtrip() {
        assert_eq!(ECANCELED, 125);
        let req = GatewayRequest::LlmStream {
            aid: 5,
            request_id: 42,
            system: "sys".into(),
            prompt: "".into(),
            max_tokens: 128,
            messages: vec![LlmMessage { role: "user".into(), content: serde_json::json!("stream hi") }],
            tools: vec![serde_json::json!({"name": "lookup"})],
            model: Some("claude-sonnet-5-5".into()),
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            GatewayRequest::LlmStream { aid: 5, request_id: 42, max_tokens: 128, ref messages, ref tools, ref model, .. }
            if messages.len() == 1 && tools.len() == 1 && model.as_deref() == Some("claude-sonnet-5-5")
        ));

        let cancel = GatewayRequest::Cancel { aid: 5, request_id: 42 };
        let mut buf = Vec::new();
        write_msg(&mut buf, &cancel).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::Cancel { aid: 5, request_id: 42 }));

        let chunk = GatewayResponse::LlmChunk {
            text_delta: "hel".into(),
            tool_calls_delta: vec![],
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &chunk).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayResponse::LlmChunk { ref text_delta, .. } if text_delta == "hel"));

        let done = GatewayResponse::LlmDone {
            text: "hello".into(),
            input_tokens: 12,
            output_tokens: 5,
            tool_calls: vec![serde_json::json!({"type": "tool_use", "name": "lookup"})],
            cancelled: true,
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &done).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            GatewayResponse::LlmDone { ref text, input_tokens: 12, output_tokens: 5, ref tool_calls, cancelled: true }
            if text == "hello" && tool_calls.len() == 1
        ));
    }

    #[test]
    fn a1_labels_and_ro_mounts_compat_and_validation() {
        // 旧版 AgentSpec / AgentInfo / Register 帧(无 labels/ro_mounts)必须向后兼容
        let legacy_spec = br#"{"bundle_path":"/agents/echo","parent":0,"quota":{"cpu_ms":1000,"mem_bytes":1024,"wall_ms":0},"inherit":false,"priority":0,"args":[]}"#;
        let spec: AgentSpec = serde_json::from_slice(legacy_spec).unwrap();
        assert!(spec.labels.is_empty());
        assert!(spec.ro_mounts.is_empty());

        let legacy_reg = br#"{"Register":{"aid":9,"parent":0,"declared":500}}"#;
        let reg: GatewayRequest = serde_json::from_slice(legacy_reg).unwrap();
        assert!(matches!(reg, GatewayRequest::Register { aid: 9, parent: 0, declared: 500, ref labels } if labels.is_empty()));

        // 新字段往返
        let mut labels = BTreeMap::new();
        labels.insert("rongos.space".into(), "rel-v0.4".into());
        labels.insert("rongos.role".into(), "ai-code".into());
        assert!(validate_labels(&labels).is_ok());

        let spec = AgentSpec {
            bundle_path: "/agents/worker".into(),
            parent: 0,
            quota: Quota::default(),
            inherit: true,
            priority: 0,
            args: vec![],
            labels: labels.clone(),
            ro_mounts: vec![MountSpec {
                source: "/var/lib/rongos/shared/kb".into(),
                target: "/mnt/rongos/kb".into(),
            }],
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &Request::Spawn(spec)).unwrap();
        let back: Request = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            Request::Spawn(ref s) if s.labels == labels && s.ro_mounts.len() == 1 && s.ro_mounts[0].target == "/mnt/rongos/kb"
        ));

        // 校验拒绝非法键/值/数量
        let mut bad_key = BTreeMap::new();
        bad_key.insert("BadKey".into(), "ok".into());
        assert!(validate_labels(&bad_key).is_err());

        let mut bad_val = BTreeMap::new();
        bad_val.insert("rongos.space".into(), "a\nb".into());
        assert!(validate_labels(&bad_val).is_err());

        let mut too_many = BTreeMap::new();
        for i in 0..=MAX_LABELS {
            too_many.insert(format!("k{i}"), "v".into());
        }
        assert!(validate_labels(&too_many).is_err());
    }

    #[test]
    fn embedding_request_and_result_frames_roundtrip() {
        // 15.2:Embedding 请求变体 serde_json 往返
        let req = GatewayRequest::Embedding {
            aid: 9,
            model: Some("emb-1".into()),
            inputs: vec!["hello".into(), "world".into()],
            dimensions: Some(3),
            max_tokens: 256,
        };
        let json = serde_json::to_vec(&req).unwrap();
        let back: GatewayRequest = serde_json::from_slice(&json).unwrap();
        assert!(matches!(
            back,
            GatewayRequest::Embedding { aid: 9, ref model, ref inputs, dimensions: Some(3), max_tokens: 256 }
                if model.as_deref() == Some("emb-1")
                    && inputs == &vec!["hello".to_string(), "world".to_string()]
        ));

        // UDS 帧往返(write_msg/read_msg)
        let mut buf = Vec::new();
        write_msg(&mut buf, &req).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            GatewayRequest::Embedding { aid: 9, dimensions: Some(3), max_tokens: 256, .. }
        ));

        // 旧帧形态(缺省 model/dimensions)兼容反序列化
        let legacy = br#"{"Embedding":{"aid":4,"inputs":["x"],"max_tokens":20}}"#;
        let back: GatewayRequest = serde_json::from_slice(legacy).unwrap();
        assert!(matches!(
            back,
            GatewayRequest::Embedding { aid: 4, ref inputs, model: None, dimensions: None, max_tokens: 20 }
                if inputs.len() == 1
        ));

        // EmbeddingResult 响应往返
        let resp = GatewayResponse::EmbeddingResult {
            ok: true,
            vectors: vec![vec![0.5, -1.25], vec![0.0, 2.0]],
            dimensions: 2,
            input_tokens: 17,
            reconciliation_id: Some(3),
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &resp).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            GatewayResponse::EmbeddingResult { ok: true, ref vectors, dimensions: 2, input_tokens: 17, reconciliation_id: Some(3) }
                if vectors == &vec![vec![0.5, -1.25], vec![0.0, 2.0]]
        ));

        // 旧帧形态(缺省 reconciliation_id)兼容反序列化
        let legacy_resp = br#"{"EmbeddingResult":{"ok":true,"vectors":[[1.0]],"dimensions":1,"input_tokens":5}}"#;
        let back: GatewayResponse = serde_json::from_slice(legacy_resp).unwrap();
        assert!(matches!(
            back,
            GatewayResponse::EmbeddingResult { ok: true, dimensions: 1, input_tokens: 5, reconciliation_id: None, .. }
        ));
    }

    #[test]
    fn route_status_request_and_response_frames_roundtrip() {
        let mut buf = Vec::new();
        write_msg(&mut buf, &GatewayRequest::RouteStatus).unwrap();
        let back: GatewayRequest = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(back, GatewayRequest::RouteStatus));

        let resp = GatewayResponse::RouteStatus {
            route: "remote-first".into(),
            provider: "openai".into(),
            model: "glm-4.5".into(),
            remote_configured: true,
            api_key_present: true,
            local_configured: false,
            embedding_configured: true,
            model_aliased: true,
        };
        let mut buf = Vec::new();
        write_msg(&mut buf, &resp).unwrap();
        let back: GatewayResponse = read_msg(&mut buf.as_slice()).unwrap();
        assert!(matches!(
            back,
            GatewayResponse::RouteStatus {
                ref route,
                ref provider,
                ref model,
                remote_configured: true,
                api_key_present: true,
                local_configured: false,
                embedding_configured: true,
                model_aliased: true,
            } if route == "remote-first" && provider == "openai" && model == "glm-4.5"
        ));
    }
}
