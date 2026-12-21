//! 进程内全栈测试:真 UDS + 真 fork/exec。容器内 cgroup 通常只读,故关闭 cgroup。
//! 本文件只放一个测试:每测试二进制必须单测试(见 common/mod.rs 顶部说明)。
mod common;

use common::{boot_server, write_bundle};
use std::time::Duration;

#[test]
fn common_fixture_resolves_usr_bin_fallback_for_macos_tools() {
    let resolved = common::resolve_fixture_source("/bin/true");
    assert!(std::path::Path::new(&resolved).exists(), "fixture source must exist: {resolved}");
    assert!(resolved.ends_with("/true"));
}

#[cfg(target_os = "macos")]
#[test]
fn common_fixture_wraps_signed_macos_system_tools() {
    let tmp = std::env::temp_dir().join(format!("rongos-fixture-wrapper-{}", std::process::id()));
    let bundle = common::write_bundle(&tmp, "wrapper", "/bin/true");
    let manifest = std::fs::read_to_string(std::path::Path::new(&bundle).join("manifest.toml")).unwrap();
    let entry = manifest
        .lines()
        .find_map(|line| line.strip_prefix("entry = \""))
        .and_then(|line| line.strip_suffix("\""))
        .unwrap()
        .to_string();
    let contents = std::fs::read_to_string(std::path::Path::new(&bundle).join(entry)).unwrap();
    assert!(contents.starts_with("#!/bin/sh\n"));
    let _ = std::fs::remove_dir_all(tmp);
}

#[cfg(target_os = "macos")]
#[test]
fn common_fixture_wraps_signed_shell_tool() {
    let tmp = std::env::temp_dir().join(format!("rongos-shell-wrapper-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let entry = tmp.join("sh");
    common::copy_shell_fixture(&entry);
    let contents = std::fs::read_to_string(entry).unwrap();
    assert!(contents.starts_with("#!/bin/sh\n"));
    let _ = std::fs::remove_dir_all(tmp);
}

#[test]
fn full_m1_lifecycle() {
    let tmp = std::env::temp_dir().join(format!("rongos-it8-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    boot_server(&tmp);

    let bundle = write_bundle(&tmp, "sleeper", "/bin/sleep");
    let mk = |wall_ms: u64, args: Vec<String>| abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent: 0,
        quota: abi::Quota { wall_ms, ..abi::Quota::unspecified() },
        inherit: false,
        priority: 0,
        args,
        ..Default::default()
    };

    // —— spawn / info / list ——
    let aid = librongos::spawn(&mk(0, vec!["30".into()])).unwrap();
    let info = librongos::info(aid).unwrap();
    assert_eq!(info.state, abi::AgentState::Running);
    assert_eq!(info.name, "sleeper");
    assert!(info.pid.is_some());
    assert_eq!(info.quota, abi::Quota::default());
    assert!(librongos::list().unwrap().iter().any(|i| i.aid == aid));

    // —— 轻量 suspend/resume ——
    librongos::suspend(aid, false).unwrap();
    assert_eq!(librongos::info(aid).unwrap().state, abi::AgentState::Suspended { deep: false });
    librongos::resume(aid).unwrap();
    assert_eq!(librongos::info(aid).unwrap().state, abi::AgentState::Running);

    // 非法转移:suspend 已 suspend 的 agent 应报错
    librongos::suspend(aid, false).unwrap();
    assert!(librongos::suspend(aid, false).is_err());

    // —— kill → Zombie 可见 → wait 回收 ——
    librongos::kill(aid).unwrap();
    for _ in 0..50 {
        if librongos::info(aid).unwrap().state == abi::AgentState::Zombie {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let z = librongos::info(aid).unwrap();
    assert_eq!(z.state, abi::AgentState::Zombie);
    assert!(z.exit.unwrap().signal.is_some(), "sleep 应死于信号");
    // Task 8 裁定语义:对 Zombie 状态 agent kill 返回 Ok(无操作),而非 ESRCH/EINVAL
    librongos::kill(aid).unwrap();
    assert_eq!(librongos::info(aid).unwrap().state, abi::AgentState::Zombie, "kill 不得改变 Zombie 状态");
    // proc 导出:Zombie 期间文件存在且内容正确(后台导出线程异步刷盘,有界轮询)
    let ppath = tmp.join("agents").join(aid.to_string());
    let mut ptext = String::new();
    for _ in 0..100 {
        ptext = std::fs::read_to_string(&ppath).unwrap_or_default();
        if ptext.contains("state=Zombie") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ptext.contains("state=Zombie"), "proc 导出内容: {ptext}");
    assert!(ptext.contains("name=sleeper"));

    let st = librongos::wait(aid).unwrap();
    assert!(st.signal.is_some());
    assert!(librongos::info(aid).is_err(), "回收后应 ESRCH");
    assert!(librongos::wait(aid).is_err(), "重复 wait 应 ESRCH");

    // —— 竞态回归(Task 7 审查 Important-1):立即退出的子进程不得卡死 Running ——
    // /bin/true 可能在 do_spawn 的 spawn→insert 窗口内死透;退出状态经 pending_exits
    // 对账后必须出现在 info/wait,而非永远 Running。
    let flash = write_bundle(&tmp, "flash", "/bin/true");
    let spec_flash = abi::AgentSpec { bundle_path: flash, ..mk(0, vec![]) };
    let aid3 = librongos::spawn(&spec_flash).unwrap();
    let mut zi = None;
    for _ in 0..100 {
        let i = librongos::info(aid3).unwrap();
        if i.state == abi::AgentState::Zombie {
            zi = Some(i);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let zi = zi.expect("立即退出的 agent 应到 Zombie,而非永远 Running");
    assert_eq!(zi.exit.unwrap().code, Some(0), "早退状态不得丢失");
    assert_eq!(librongos::wait(aid3).unwrap().code, Some(0), "wait 应回收早退 agent");

    // —— wall 配额强制:0.8s 后必须死,原因 WallClockExceeded ——
    let aid2 = librongos::spawn(&mk(800, vec!["30".into()])).unwrap();
    let t0 = std::time::Instant::now();
    let st2 = librongos::wait(aid2).unwrap();
    assert_eq!(st2.reason, abi::ExitReason::WallClockExceeded);
    assert!(t0.elapsed() < Duration::from_secs(4), "wall 应在 ~0.8s(+优雅期)内终止");

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
}
