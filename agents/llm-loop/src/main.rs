//! llm-loop:协作式 LLM 循环 agent(测试被试;不进 README 演示)。
//! counter 的 LLM 版:每 tick 一次 llm_call,tick 间睡 500ms;SUSPEND_FLAG 置位时
//! checkpoint_suspend(tick)——DEEP 深挂起/跨重启恢复与 counter 完全同构。
//! 单轮 llm-demo 首调余额恒>0(末笔透支),永远到不了"第二次调用被拒"与
//! "协作深挂起"两个判据,故测试场景用本 agent。
use librongos::LlmError;

const SYSTEM: &str = "You are a test agent inside rongos. Answer with one short sentence.";
const MAX_TOKENS: u32 = 64;

fn main() {
    librongos::install_suspend_handler();
    // checkpoint payload = 已完成的 tick 数;恢复后从下一 tick 继续(counter 同构)。
    // checkpoint_path() 返回 Option<String>(路径可能未注入),先解包再读文件
    let mut tick: u32 = librongos::checkpoint_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if tick > 0 {
        println!("resumed from tick {tick}");
    }
    loop {
        tick += 1;
        match librongos::llm_call(SYSTEM, &format!("call {tick}"), MAX_TOKENS) {
            Ok(out) => println!("tick {tick}: {} [tokens] in={} out={}", out.text, out.input_tokens, out.output_tokens),
            Err(LlmError::Quota) => {
                eprintln!("llm-loop: quota exceeded at tick {tick}");
                std::process::exit(abi::EXIT_QUOTA);
            }
            Err(e) => {
                eprintln!("llm-loop: llm_call 失败: {e:?}");
                std::process::exit(1);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        if librongos::suspend_requested() {
            if let Err(e) = librongos::checkpoint_suspend(&tick.to_string().into_bytes()) {
                eprintln!("llm-loop: checkpoint 失败: {e:?}");
            }
            librongos::clear_suspend_requested();
        }
    }
}
