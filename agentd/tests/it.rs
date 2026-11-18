//! 进程内全栈测试:真 UDS + 真 fork/exec。容器内 cgroup 通常只读,故关闭 cgroup。
use std::time::Duration;

fn boot_server(tmp: &std::path::Path) {
    let sock = tmp.join("agentd.sock");
    let proc_dir = tmp.join("agents");
    let sock2 = sock.clone();
    let pd = proc_dir.clone();
    std::thread::spawn(move || agentd::serve(&sock2, &pd, false).unwrap());
    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sock.exists(), "agentd socket 未就绪");
}

fn write_bundle(tmp: &std::path::Path, name: &str, entry: &str) -> String {
    let b = tmp.join(name);
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(b.join("manifest.toml"), format!("name = \"{name}\"\nentry = \"{entry}\"\n")).unwrap();
    b.to_string_lossy().into()
}

#[test]
fn spawn_info_list_reap() {
    let tmp = std::env::temp_dir().join(format!("rongos-it7-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let sock = tmp.join("agentd.sock");
    std::env::set_var("RONGOS_SOCK", &sock);
    boot_server(&tmp);

    // bundle:/bin/sleep 30(容器内必有)
    let bundle = write_bundle(&tmp, "sleeper", "/bin/sleep");
    let spec = abi::AgentSpec {
        bundle_path: bundle,
        parent: 0,
        quota: abi::Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["30".into()],
    };
    let aid = librongos::spawn(&spec).unwrap();

    let info = librongos::info(aid).unwrap();
    assert_eq!(info.state, abi::AgentState::Running);
    assert_eq!(info.name, "sleeper");
    assert!(info.pid.is_some());
    // 默认配额(manifest 未声明 → ABI 默认)
    assert_eq!(info.quota, abi::Quota::default());

    // list 含该 agent
    assert!(librongos::list().unwrap().iter().any(|i| i.aid == aid));

    // kill 之,等 reaper 标记 Zombie
    kill_placeholder_wait_exit(aid);
    for _ in 0..50 {
        if librongos::info(aid).unwrap().state == abi::AgentState::Zombie {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let z = librongos::info(aid).unwrap();
    assert_eq!(z.state, abi::AgentState::Zombie);
    assert!(z.exit.unwrap().signal.is_some(), "sleep 应死于信号");

    // proc 导出:Zombie 期间文件存在且含 state=Zombie
    let p = tmp.join("agents").join(aid.to_string());
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains("state=Zombie"), "proc 导出内容: {text}");
    assert!(text.contains("name=sleeper"));

    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&tmp);
}

// 测试辅助:Task 8 接通 librongos::kill 前的占位——直接对 info 拿到的 pid 发 SIGTERM。
fn kill_placeholder_wait_exit(aid: u32) {
    let pid = librongos::info(aid).unwrap().pid.unwrap() as i32;
    unsafe { libc::kill(pid, libc::SIGTERM); }
}
