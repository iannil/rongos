//! gateway:LLM 推理网关(UDS,按 aid 记账;spec M3b §3.1-§3.5)。
//! 与 agentd 平级:agentd 仅 Register/Unregister fire-and-forget;agent 经
//! librongos::llm_call 连入。单线程 accept 循环(YAGNI,上游调用期间串行化)。

pub mod cred;
pub mod ledger;
pub mod upstream;

use abi::{read_msg, write_msg, GatewayRequest};
use std::io::Result;
use std::os::unix::net::UnixListener;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Config {
    pub upstream_url: String,
    pub api_key: Option<String>,
    pub model: String,
    /// 探针自检:启动即无凭据外发一次,401/403=链路通,打印后退出(spec §3.7)
    pub probe: bool,
    /// M5:local 第三上游(OpenAI 兼容;Some 才启用回落——显式 opt-in,spec §3.2)
    pub local_url: Option<String>,
}

pub fn run(sock_path: &Path, proc_dir: &Path, ledger_path: &Path, cfg: Config) -> Result<()> {
    // 探针在 bind 之前:探针进程退出后 watch 循环会再拉起,不留半开 socket
    if cfg.probe {
        // fix-now I-2:探针=无凭据是不变式,须强制剥离——否则带 key 时 200 → 判 FAIL
        // → exit 1 → init.sh watch 秒级拉起再探,真实 API 无限计费循环。
        std::process::exit(upstream::probe(&Config { api_key: None, ..cfg }));
    }
    if let Some(parent) = sock_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    if cfg.upstream_url.starts_with("https://") && cfg.api_key.is_none() {
        // anthropic 无 key:诚实降级——不退出(记账/注册照常),调用时上游 401 向上
        eprintln!("gateway: RONGOS_ANTHROPIC_KEY 未配置,LLM 调用将以 401 诚实失败");
    }
    println!("gateway ready (upstream={})", cfg.upstream_url);
    let mut ledger = ledger::load(ledger_path);
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        // SO_PEERCRED 在 accept 层取(peer_cred 属于连接,handle 只收 pid;
        // musl 无 stable std API,经 cred::peer_pid 的 getsockopt 直取)
        let peer_pid = cred::peer_pid(&s);
        let Ok(req) = read_msg::<GatewayRequest>(&mut s) else { continue };
        eprintln!("gateway: {req:?}");
        let resp = ledger::handle_with_fallback(&mut ledger, proc_dir, peer_pid, ledger_path, &cfg, &upstream::call_messages, &upstream::call_openai, req);
        let _ = write_msg(&mut s, &resp);
    }
    Ok(())
}
