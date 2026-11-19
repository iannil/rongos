//! M3a 全栈:超时降级 + DEEP 深挂起全链(counter 协作)+ resume 失败回退 + resume 成功。
//! 单测试文件:见 common/mod.rs 顶部说明(reaper waitpid(-1) 进程全局)。
mod common;

use common::{boot_server_with_timeout, write_bundle};
use std::time::Duration;

#[test]
fn m3_deep_suspend_full_chain() {
    let tmp = std::env::temp_dir().join(format!("rongos-it-m3a-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    // 800ms(非 300ms):counter 轮询周期 500ms,协作 checkpoint 最迟 ~500ms+ε 到达,
    // 超时必须大于它才不会把协作者误降级(不压边界);降级路径 800ms 兜底,仍远短于生产 5s
    boot_server_with_timeout(&tmp, Duration::from_millis(800));
    let counter_bin = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-linux-musl/debug/counter");
    // 注:cargo test 不链接无测试的纯 bin 成员——counter 须先经
    // `cargo build -p agent-counter --target x86_64-unknown-linux-musl` 落到此路径
    assert!(std::path::Path::new(counter_bin).exists(), "counter 测试二进制缺失: {counter_bin}(先跑 cargo build -p agent-counter --target x86_64-unknown-linux-musl)");
    let bundle = write_bundle(&tmp, "counter", counter_bin);
    let mk = || abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent: 0,
        quota: abi::Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec![],
    };
    let root = std::path::Path::new(agentd::checkpoint::CHECKPOINT_ROOT);
    let wait_state = |aid: u32, pred: &dyn Fn(&abi::AgentInfo) -> bool| {
        for _ in 0..50 {
            let i = librongos::info(aid).unwrap();
            if pred(&i) {
                return i;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("状态未在 5s 内到达: {:?}", librongos::info(aid).unwrap());
    };

    // —— 0) 占位烧掉 aid 1:m2_ckpt(并行测试二进制,表同样从 1 起分配)与本测试共用
    // CHECKPOINT_ROOT 文件系统;本测试 aid 错开到 2+,且 DEEP entry 在最大 aid 上,
    // 即使 m2 的 server 启动扫描采纳了本测试的 entry.toml,其 alloc 也只会越过本测试的
    // aid 空间——两个进程的表独立,文件系统却共享,aid 空间隔离是唯一防互踩手段 ——
    let burn = librongos::spawn(&abi::AgentSpec {
        bundle_path: write_bundle(&tmp, "burn", "/bin/sleep"),
        ..mk()
    }).unwrap();
    librongos::kill(burn).unwrap();
    librongos::wait(burn).unwrap();

    // —— 1) 超时降级:sh trap 掉 SIGUSR1 再 exec sleep——不轮询协作标志、永不 checkpoint,
    // 800ms 后 SIGSTOP 轻量档,pid 保留。(裸 /bin/sleep 对 SIGUSR1 的默认处置是终止,
    // 且无参 sleep 即刻退出,根本走不到降级路径;SIG_IGN 经 exec 继承,信号从第一条指令起无效)——
    let sleep_bundle = write_bundle(&tmp, "sleeper", "/bin/sh");
    let aid2 = librongos::spawn(&abi::AgentSpec {
        bundle_path: sleep_bundle,
        args: vec!["-c".into(), "trap '' USR1; exec sleep 30".into()],
        ..mk()
    }).unwrap();
    wait_state(aid2, &|i2| i2.state == abi::AgentState::Running);
    std::thread::sleep(Duration::from_millis(300)); // settle:sh 启动并执行 trap(毫秒级,300ms 足量)
    librongos::suspend(aid2, true).unwrap();
    let i2 = wait_state(aid2, &|i2| matches!(i2.state, abi::AgentState::Suspended { deep: false }));
    assert!(i2.pid.is_some(), "降级 SIGSTOP,进程仍在");
    assert!(!root.join(aid2.to_string()).join("entry.toml").exists(), "降级不留 entry");

    // —— 2) 轻量档 resume(SIGCONT)→ kill/wait 清场 ——
    librongos::resume(aid2).unwrap();
    wait_state(aid2, &|i2| i2.state == abi::AgentState::Running);
    librongos::kill(aid2).unwrap();
    wait_state(aid2, &|i2| i2.state == abi::AgentState::Zombie);
    librongos::wait(aid2).unwrap();

    // —— 3) DEEP 协作全链:counter 轮询 → checkpoint_suspend → agentd 落盘+终止 ——
    let aid = librongos::spawn(&mk()).unwrap();
    wait_state(aid, &|i| i.state == abi::AgentState::Running);
    // settle:Running 在表插入(fork)时即为真,而 counter 的 exec→main 首行
    // install_suspend_handler 是微秒级——等一拍再发 SIGUSR1,消除启动竞态
    std::thread::sleep(Duration::from_millis(300));
    librongos::suspend(aid, true).unwrap();
    let i = wait_state(aid, &|i| matches!(i.state, abi::AgentState::Suspended { deep: true }));
    assert_eq!(i.pid, None, "DEEP 挂起进程已终止");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "checkpoint 落盘");
    assert!(root.join(aid.to_string()).join("entry.toml").exists(), "entry.toml 落盘");

    // —— 4) resume 失败回退:bundle 已删 → EINVAL;条目保持 DEEP;checkpoint/entry 不删 ——
    std::fs::remove_dir_all(&bundle).unwrap();
    match librongos::resume(aid) {
        Err(librongos::AbiError::Invalid) => {}
        other => panic!("bundle 缺失的 resume 应 EINVAL 回退: {other:?}"),
    }
    let i = librongos::info(aid).unwrap();
    assert!(matches!(i.state, abi::AgentState::Suspended { deep: true }), "失败回退保持 DEEP: {i:?}");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "回退不删 checkpoint");

    // —— 5) 恢复 bundle 后 resume 成功:新进程 + RUNNING + entry.toml 已清 ——
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::copy(counter_bin, std::path::Path::new(&bundle).join("agent")).unwrap();
    std::fs::write(
        std::path::Path::new(&bundle).join("manifest.toml"),
        "name = \"counter\"\nentry = \"agent\"\n",
    ).unwrap();
    librongos::resume(aid).unwrap();
    let i = wait_state(aid, &|i2| i2.state == abi::AgentState::Running);
    assert!(i.pid.is_some(), "resume 后有新 pid");
    assert!(!root.join(aid.to_string()).join("entry.toml").exists(), "离开 DEEP 时 entry.toml 已删");
    assert!(root.join(aid.to_string()).join("checkpoint").exists(), "checkpoint 保留");

    // —— 6) DEEP-resumed 的 counter 也清场 ——
    librongos::kill(aid).unwrap();
    wait_state(aid, &|i2| i2.state == abi::AgentState::Zombie);
    librongos::wait(aid).unwrap();

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
    for a in [aid, aid2] {
        let _ = std::fs::remove_dir_all(root.join(a.to_string()));
    }
}
