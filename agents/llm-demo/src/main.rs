//! llm-demo:单轮 LLM 演示 agent(spec M3b §3.6)。
//! args = prompt;成功打印回复与 usage,exit 0;配额拒绝 exit(3)(EXIT_QUOTA,
//! agentd 映射 QuotaExceeded);上游/连接错误 exit 1(诚实失败,不冒充配额语义)。
use librongos::LlmError;

const SYSTEM: &str = "You are a demo agent inside rongos, a research OS where agents are first-class citizens. Answer concisely.";
const MAX_TOKENS: u32 = 256;

fn main() {
    // 统一纪律(M3a counter 同款):启动首行预装 SIGUSR1 handler
    librongos::install_suspend_handler();
    let prompt = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    if prompt.is_empty() {
        eprintln!("llm-demo: 用法 <prompt>");
        std::process::exit(1);
    }
    match librongos::llm_call(SYSTEM, &prompt, MAX_TOKENS) {
        Ok(out) => {
            println!("{}", out.text);
            println!("[tokens] input={} output={}", out.input_tokens, out.output_tokens);
        }
        Err(LlmError::Quota) => {
            eprintln!("llm-demo: quota exceeded");
            std::process::exit(abi::EXIT_QUOTA);
        }
        Err(e) => {
            eprintln!("llm-demo: llm_call 失败: {e:?}");
            std::process::exit(1);
        }
    }
}
