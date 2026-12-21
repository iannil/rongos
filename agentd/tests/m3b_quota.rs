//! M3b 全链(宿主,容器):agentd + 真 gateway(假 mock 上游)+ 真二进制。
//! ① llm-demo 成功:预算 130 → exit 0,账本余 10(usage 100+20 的精确函数);
//! ② llm-loop DEEP 链:预算 110 → tick1 透支(-10)→ suspend deep(协作 checkpoint)
//!    → resume → tick2 被拒(余额 -10≤0)→ exit(3) → reason=QuotaExceeded
//!    (10f9638 同构映射的正向样本,宿主侧)。
//! ⚠️ 每测试二进制必须只含一个全栈测试(reaper waitpid(-1) 进程全局,见 common)。
mod common;

use common::{boot_gateway, boot_server, write_bundle};
use std::time::Duration;

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux musl LLM agent artifacts and gateway credential semantics"
)]
fn m3b_quota_full_chain() {
    let tmp = std::env::temp_dir().join(format!("rongos-m3b-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    let gw_sock = tmp.join("gateway.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_GATEWAY_SOCK", &gw_sock);
    boot_server(&tmp);
    boot_gateway(&tmp, &gw_sock);
    let ledger_path = tmp.join("gateway-ledger.json");
    let demo_bin = common::target_bin("llm-demo");
    let loop_bin = common::target_bin("llm-loop");
    assert!(std::path::Path::new(&demo_bin).exists(), "llm-demo debug 产物缺失: {demo_bin}");
    assert!(std::path::Path::new(&loop_bin).exists(), "llm-loop debug 产物缺失: {loop_bin}");

    // ① 成功链
    let bundle1 = write_bundle(&tmp, "llm-demo", &demo_bin);
    let aid1 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle1,
        parent: 0,
        quota: abi::Quota { tokens: 130, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec!["hello".into()], ..Default::default()
    }).unwrap();
    let st1 = librongos::wait(aid1).unwrap();
    assert!(matches!(st1.reason, abi::ExitReason::Normal), "{st1:?}");
    assert_eq!(st1.code, Some(0));
    let led_text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(led_text.contains(r#""remaining":10"#), "账本应余 10: {led_text}");

    // ② DEEP 链:tick1 透支 → deep → resume → tick2 被拒 → exit(3)
    let bundle2 = write_bundle(&tmp, "llm-loop", &loop_bin);
    let aid2 = librongos::spawn(&abi::AgentSpec {
        bundle_path: bundle2,
        parent: 0,
        quota: abi::Quota { tokens: 110, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec![], ..Default::default()
    }).unwrap();
    // tick1 完成的铁证 = 账本见 -10(Register 落 110 → 末笔透支扣 120;账本落盘在
    // 响应前同步完成)。此刻 agent 必在 500ms tick 间隙且 handler 已装(tick1 已跑完),
    // 立即发 deep 即落协作窗口——事件驱动取代 brief 原稿的固定 1.5s 睡眠:
    // 后者在 warm 容器必红(tick2 于 ~0.55s 即被拒 exit(3),suspend 只见 Zombie)
    let mut tick1_done = false;
    for _ in 0..200 {
        if let Ok(t) = std::fs::read_to_string(&ledger_path) {
            if t.contains(r#""remaining":-10"#) {
                tick1_done = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(tick1_done, "tick1 未在 10s 内透支落账(账本无 -10)");
    librongos::suspend(aid2, true).unwrap();
    librongos::resume(aid2).unwrap();
    let st2 = librongos::wait(aid2).unwrap();
    assert_eq!(st2.code, Some(3), "余额≤0 二调应被拒 exit(3): {st2:?}");
    assert!(matches!(st2.reason, abi::ExitReason::QuotaExceeded), "{st2:?}");
    let led_text = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(led_text.contains(r#""remaining":-10"#), "透支后应 -10: {led_text}");

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_GATEWAY_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
}
