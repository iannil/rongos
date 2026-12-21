//! M6 集成测试(单进程单 server 纪律,见 common/mod.rs):
//! 1. agentd 崩溃重启接管(启动前预置 runtime.json + 真活体进程 → 启动后 re-adopt → kill → reaper 经 pid_alive 探出退出并转 Zombie → wait 回收)
//! 2. 磁盘配额强制(disk_bytes 超限拒绝 EAGAIN,限额内放行)与 pids_max 透传

mod common;

use abi::{AgentSpec, AgentState, Quota};
use std::process::Command;

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux checkpoint root and crash re-adopt runtime"
)]
fn m6_disk_quota_and_crash_readopt() {
    let dir = std::env::temp_dir().join(format!("rongos-m6-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let sock = dir.join("agentd.sock");
    let rt_path = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_RUNTIME_STATE", &rt_path);

    let sleep_bundle = common::write_bundle(&dir, "sleeper", "/bin/sleep");

    // 1. 预置一个模拟"崩溃前遗留"的真实活体进程 + runtime.json(aid=7)
    let mut orphan_child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let orphan_pid = orphan_child.id();
    agentd::runtime::save_runtime(
        &rt_path,
        &agentd::runtime::RuntimeSnapshot {
            next_aid: 8,
            entries: vec![agentd::runtime::RuntimeEntry {
                aid: 7,
                parent: 0,
                name: "sleeper".into(),
                state: AgentState::Running,
                quota: Quota::default(),
                pid: orphan_pid,
                cgroup: None,
                args: vec!["30".into()],
                bundle_path: sleep_bundle.clone(),
                privileged: false,
                labels: Default::default(),
                ro_mounts: vec![],
            }],
        },
    )
    .unwrap();

    // 启动单个 agentd:应自动接管 aid=7
    common::boot_server(&dir);
    let adopted = librongos::info(7).expect("崩溃前遗留活体进程必须被 re-adopt");
    assert_eq!(adopted.state, AgentState::Running);
    assert_eq!(adopted.pid, Some(orphan_pid));

    // 经新 agentd 终止并 wait 回收(pid_alive 识别 /proc/<pid>/stat 为 Z 后转 Zombie)
    librongos::kill(7).unwrap();
    let st = librongos::wait(7).unwrap();
    assert_eq!(st.reason, abi::ExitReason::Other);
    let _ = orphan_child.wait();

    // 2. 新 spawn 应避让 aid=7(>=8),并携带 disk_bytes=32 / pids_max=16
    let aid = librongos::spawn(&AgentSpec {
        bundle_path: sleep_bundle,
        parent: 0,
        quota: Quota { disk_bytes: 32, pids_max: 16, ..Quota::unspecified() },
        inherit: false,
        priority: 0,
        args: vec!["30".into()], ..Default::default()
    })
    .unwrap();
    assert!(aid >= 8, "alloc_aid 必须越过已接管的 aid=7,得到 {aid}");
    let info = librongos::info(aid).unwrap();
    assert_eq!(info.quota.disk_bytes, 32);
    assert_eq!(info.quota.pids_max, 16);

    // 磁盘配额强制:64B 超限 → EAGAIN;16B 允许 → Ok
    std::env::set_var(abi::ENV_AID, aid.to_string());
    assert_eq!(librongos::checkpoint(&vec![b'a'; 64]), Err(librongos::AbiError::Again));
    assert!(librongos::checkpoint(&vec![b'b'; 16]).is_ok());
    std::env::remove_var(abi::ENV_AID);

    // 确认运行时快照已持久化该新 agent
    let saved = agentd::runtime::load_runtime(&rt_path);
    assert!(saved.entries.iter().any(|e| e.aid == aid && e.pid == info.pid.unwrap()));

    librongos::kill(aid).unwrap();
    let _ = librongos::wait(aid).unwrap();

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
