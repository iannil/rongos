//! M2 全栈回归:checkpoint 全栈(真实 CHECKPOINT_ROOT)+ containment 端到端
//! + exec 失败回传(非 ELF entry → EINVAL,Task 7 审查移交)。
//! 单测试文件:见 common/mod.rs 说明。
mod common;

use common::{boot_server, write_bundle};
use std::time::Duration;

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux checkpoint root and lifecycle semantics"
)]
fn m2_checkpoint_and_containment() {
    let tmp = std::env::temp_dir().join(format!("rongos-it-m2c-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    boot_server(&tmp);
    let bundle = write_bundle(&tmp, "sleeper", "/bin/sleep");
    let mk = |args: Vec<String>| abi::AgentSpec {
        bundle_path: bundle.clone(),
        parent: 0,
        quota: abi::Quota::unspecified(),
        inherit: false,
        priority: 0,
        args,
        ..Default::default()
    };

    // —— checkpoint:Running 可存,Zombie 拒绝,wait 后文件保留 ——
    let aid = librongos::spawn(&mk(vec!["30".into()])).unwrap();
    std::env::set_var(abi::ENV_AID, aid.to_string());
    librongos::checkpoint(b"state-1").unwrap();
    let cp = std::path::Path::new(agentd::checkpoint::CHECKPOINT_ROOT).join(aid.to_string()).join("checkpoint");
    assert_eq!(std::fs::read(&cp).unwrap(), b"state-1");
    librongos::checkpoint(b"state-2").unwrap();
    assert_eq!(std::fs::read(&cp).unwrap(), b"state-2", "覆盖写");
    librongos::kill(aid).unwrap();
    for _ in 0..50 {
        if librongos::info(aid).unwrap().state == abi::AgentState::Zombie { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(librongos::checkpoint(b"late").is_err(), "Zombie 不可 checkpoint");
    librongos::wait(aid).unwrap();
    assert!(cp.exists(), "wait 后 checkpoint 保留(M3 深恢复需要)");
    assert!(librongos::checkpoint(b"gone").is_err(), "回收后 ESRCH");
    std::env::remove_var(abi::ENV_AID);

    // —— containment 端到端:绝对路径 entry 的 bundle 被 spawn 拒绝 ——
    let bad = write_bundle(&tmp, "escaper", "/bin/sleep");
    std::fs::write(
        std::path::Path::new(&bad).join("manifest.toml"),
        "name = \"escaper\"\nentry = \"/bin/sleep\"\n",
    ).unwrap();
    let spec = abi::AgentSpec { bundle_path: bad, ..mk(vec![]) };
    match librongos::spawn(&spec) {
        Err(librongos::AbiError::Invalid) => {}
        other => panic!("逃逸 entry 应 EINVAL,得到 {other:?}"),
    }

    // —— exec 失败回传(Task 7 审查移交):entry 是 bundle 内真实存在但非 ELF 的文本文件,
    // containment 合法、fork 成功,但 execveat 以 ENOEXEC 失败;errno 经 CLOEXEC 管道回传,
    // spawn 必须以 EINVAL 报错,不留半成品 ——
    let notelf = tmp.join("notelf");
    std::fs::create_dir_all(&notelf).unwrap();
    std::fs::write(notelf.join("manifest.toml"), "name = \"notelf\"\nentry = \"agent\"\n").unwrap();
    std::fs::write(notelf.join("agent"), "# definitely not an elf image\n").unwrap();
    let spec = abi::AgentSpec { bundle_path: notelf.to_string_lossy().into(), ..mk(vec![]) };
    match librongos::spawn(&spec) {
        Err(librongos::AbiError::Invalid) => {}
        other => panic!("非 ELF entry 应 EINVAL(exec 失败回传),得到 {other:?}"),
    }

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(std::path::Path::new(agentd::checkpoint::CHECKPOINT_ROOT).join(aid.to_string()));
}
