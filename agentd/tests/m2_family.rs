//! M2 全栈回归:父子 spawn + 继承 min(spec §6)、孤儿挂靠 init、tree 级联
//! (根 Other / 后代 ParentKilled)、升级去重。单测试文件:见 common/mod.rs 说明。
mod common;

use common::{boot_server, write_bundle};
use std::time::Duration;

#[test]
fn full_m2_family() {
    let tmp = std::env::temp_dir().join(format!("rongos-it-m2-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    boot_server(&tmp);
    let bundle = write_bundle(&tmp, "sleeper", "/bin/sleep");
    let mk = |parent: u32, inherit: bool, quota: abi::Quota, args: Vec<String>| abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent,
        quota,
        inherit,
        priority: 0,
        args,
        ..Default::default()
    };

    // —— 父子 spawn + 继承 min(spec §6)——
    let pa = librongos::spawn(&mk(0, false, abi::Quota { cpu_ms: 500, mem_bytes: 8 * 1024 * 1024, ..abi::Quota::unspecified() }, vec!["30".into()])).unwrap();
    let kid = librongos::spawn(&mk(pa, true, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    let ki = librongos::info(kid).unwrap();
    assert_eq!(ki.parent, pa, "子应挂靠声明的父");
    assert_eq!(ki.quota.cpu_ms, 500, "inherit:min(父500, 默认1000)=500");
    assert_eq!(ki.quota.mem_bytes, 8 * 1024 * 1024, "inherit:min(父8MiB, 默认256MiB)=8MiB");
    // 非继承子不受父约束
    let kid2 = librongos::spawn(&mk(pa, false, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    assert_eq!(librongos::info(kid2).unwrap().quota.cpu_ms, 1000);
    // 父不存在 / 已 Zombie → ESRCH
    assert!(librongos::spawn(&mk(999, false, abi::Quota::unspecified(), vec![])).is_err());
    librongos::kill(pa).unwrap();
    for _ in 0..50 {
        if librongos::info(pa).unwrap().state == abi::AgentState::Zombie { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(librongos::spawn(&mk(pa, true, abi::Quota::unspecified(), vec![])).is_err(), "Zombie 父不可挂靠");
    // —— 孤儿挂靠:kill 父(非 tree),子存活且 parent=0 ——
    assert_eq!(librongos::info(kid).unwrap().parent, 0, "父 Zombie 后子应挂靠 init");
    assert_eq!(librongos::info(kid).unwrap().state, abi::AgentState::Running);

    // —— tree 级联:根 Other,后代 ParentKilled;僵尸子已挂靠;随后 wait 全可收 ——
    let ra = librongos::spawn(&mk(0, false, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    let b = librongos::spawn(&mk(ra, false, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    let c = librongos::spawn(&mk(b, false, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    librongos::kill_tree(ra).unwrap();
    let st = librongos::wait(ra).unwrap();
    assert_eq!(st.reason, abi::ExitReason::Other, "树根是普通终止");
    for v in [b, c] {
        for _ in 0..50 {
            if librongos::info(v).map(|i| i.state == abi::AgentState::Zombie).unwrap_or(false) { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        let zi = librongos::info(v).unwrap();
        assert_eq!(zi.state, abi::AgentState::Zombie, "级联后代应成僵尸");
        assert_eq!(zi.exit.unwrap().reason, abi::ExitReason::ParentKilled, "级联原因必须可观测");
        assert_eq!(zi.parent, 0, "死亡挂靠对级联受害者同样生效");
        assert!(librongos::wait(v).is_ok());
    }

    // —— 升级去重:对同一活体连续 kill 不炸不卡(两个 Ok),最终仍可回收 ——
    let d = librongos::spawn(&mk(0, false, abi::Quota::unspecified(), vec!["30".into()])).unwrap();
    librongos::kill(d).unwrap();
    librongos::kill(d).unwrap();
    assert!(librongos::wait(d).is_ok());

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
}
