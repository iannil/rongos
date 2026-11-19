//! counter agent:每 500ms 打一个 tick,直到被杀。用于 suspend/resume 与 CPU 节流演示。
//! M3a 协作(spec §3.1/§3.4):主循环周期轮询 suspend_requested();为 true 时把 tick
//! 计数作为 payload 调 checkpoint_suspend——agentd 落盘+写 entry 后终止本进程
//! (SUSPENDED(DEEP))。resume 时经 RONGOS_CHECKPOINT 读回 tick 计数续跑:
//! 状态语义归 agent,OS 只存取 payload 与交付路径。
//!
//! 已接受原型语义(defer-M3b/内核化台账):降级 SIGSTOP→resume 后残留的 SUSPEND_FLAG
//! 会让 agent 在下次轮询时自发完成一次深挂起——spec §3.2/§3.4 未定义该交互,
//! 信号协议修正(如 SIGCONT 清标志)超出本轮范围。
fn main() {
    // M3a(Task 2 审查 Minor-① 收口):启动首行显式预装 SIGUSR1 handler。
    // 惰性安装(首次 call())存在"suspend 请求先到、handler 未装"的窗口,
    // SIGUSR1 默认处置是杀进程——先装后谈。
    librongos::install_suspend_handler();
    let aid = librongos::self_aid().unwrap_or(0);
    let mut n: u64 = 0;
    if let Some(p) = librongos::checkpoint_path() {
        if let Ok(data) = std::fs::read(&p) {
            if let Some(v) = String::from_utf8(data)
                .ok()
                .and_then(|s| s.split_whitespace().last().and_then(|x| x.parse::<u64>().ok()))
            {
                n = v;
                println!("[aid={aid} counter] resumed from tick {n}");
                use std::io::Write;
                std::io::stdout().flush().unwrap();
            }
        }
    }
    loop {
        n += 1;
        println!("[aid={aid} counter] tick {n}");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        if librongos::suspend_requested() {
            // payload = 最后打印的 tick(协议:checkpoint 值恒等于已打印的最大 tick,
            // QEMU 场景续值判据依赖此不变式);成功后 agentd 将终止本进程,
            // 失败则打印并继续跑,由 agentd 超时降级兜底(spec §3.2)。
            let payload = format!("tick {n}");
            if let Err(e) = librongos::checkpoint_suspend(payload.as_bytes()) {
                println!("[aid={aid} counter] checkpoint_suspend 失败: {e:?}");
                // 防毒(I-4):服务端拒绝时清标志,防止热循环重试;成功路径无需清——
                // 成功后 agentd 终止本进程(SIGKILL),标志随进程消亡。
                librongos::clear_suspend_requested();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}
