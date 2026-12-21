//! M7 集成测试(单进程单 server 纪律,见 common/mod.rs):
//! 1. Bundle SHA-256 完整性校验(合法摘要放行,篡改二进制拒绝 EINVAL)
//! 2. 真实 Linux 内核沙箱生效验证:
//!    - no_new_privs = true → /proc/<pid>/status 中 NoNewPrivs=1(双架构必过)
//!    - seccomp = true → /proc/<pid>/status 中 Seccomp=2(原生内核必过;Apple Rosetta 翻译层不支持 x86_64 BPF 过滤时诚实跳过)

mod common;

use abi::{AgentSpec, AgentState, Quota};

fn running_under_rosetta() -> bool {
    cfg!(target_arch = "x86_64")
        && std::fs::read_to_string("/proc/cpuinfo")
            .map(|s| s.contains("VirtualApple") || s.contains("Apple"))
            .unwrap_or(false)
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires Linux namespaces and seccomp sandbox"
)]
fn m7_bundle_integrity_and_seccomp_sandbox() {
    let dir = std::env::temp_dir().join(format!("rongos-m7-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let sock = dir.join("agentd.sock");
    let rt_path = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_RUNTIME_STATE", &rt_path);
    common::boot_server(&dir);

    // 1. 合法 SHA-256 摘要 + no_new_privs=true(全平台内核均应生效)
    let bdir = dir.join("sandboxed");
    std::fs::create_dir_all(&bdir).unwrap();
    let entry_path = bdir.join("agent");
    std::fs::copy("/bin/sleep", &entry_path).unwrap();
    let digest = agentd::manifest::sha256_file(&entry_path).unwrap();
    std::fs::write(
        bdir.join("manifest.toml"),
        format!("name = \"sandboxed\"\nentry = \"agent\"\nentry_sha256 = \"{digest}\"\nno_new_privs = true\n"),
    )
    .unwrap();

    let aid = librongos::spawn(&AgentSpec {
        bundle_path: bdir.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["30".into()], ..Default::default()
    })
    .expect("合法摘要 + no_new_privs 沙箱应成功 spawn");

    let info = librongos::info(aid).unwrap();
    assert_eq!(info.state, AgentState::Running);
    let pid = info.pid.expect("Running 必有 pid");
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    assert!(
        status.lines().any(|l| l.starts_with("NoNewPrivs:") && l.trim_end().ends_with('1')),
        "子进程必须启用 NoNewPrivs=1:\n{status}"
    );
    librongos::kill(aid).unwrap();
    let _ = librongos::wait(aid).unwrap();

    // 2. 启用 seccomp-bpf 沙箱(原生内核必过并验 Seccomp=2;Rosetta x86_64 翻译层不支持 BPF 转换)
    std::fs::write(
        bdir.join("manifest.toml"),
        format!("name = \"sandboxed\"\nentry = \"agent\"\nentry_sha256 = \"{digest}\"\nno_new_privs = true\nseccomp = true\n"),
    )
    .unwrap();
    match librongos::spawn(&AgentSpec {
        bundle_path: bdir.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["30".into()], ..Default::default()
    }) {
        Ok(aid2) => {
            let pid2 = librongos::info(aid2).unwrap().pid.expect("Running 必有 pid");
            let status2 = std::fs::read_to_string(format!("/proc/{pid2}/status")).unwrap();
            assert!(
                status2.lines().any(|l| l.starts_with("Seccomp:") && l.trim_end().ends_with('2')),
                "子进程必须启用 Seccomp=2 (BPF filter):\n{status2}"
            );
            librongos::kill(aid2).unwrap();
            let _ = librongos::wait(aid2).unwrap();
        }
        Err(librongos::AbiError::Invalid) if running_under_rosetta() => {
            eprintln!("m7_security: 检测到 Apple Rosetta x86_64 翻译层,跳过内核 PR_SET_SECCOMP 实测(aarch64 原生已验)");
        }
        Err(e) => panic!("原生内核上 seccomp=true 沙箱应成功 spawn,得到: {e:?}"),
    }

    // 3. 篡改 bundle 入口二进制 → spawn 必须被 SHA-256 校验拒绝(Invalid)
    std::fs::write(&entry_path, b"tampered-binary").unwrap();
    let err = librongos::spawn(&AgentSpec {
        bundle_path: bdir.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["1".into()], ..Default::default()
    });
    assert_eq!(err, Err(librongos::AbiError::Invalid));

    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}
