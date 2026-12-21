//! M10 集成测试(单进程单 server 纪律,见 common/mod.rs):
//! 1. per-agent stdout/stderr 日志采集(0600) + librongos::logs 正常/tail/ESRCH
//! 2. D1 安全回归:
//!    - 非特权同级托管 agent 调用 Request::Logs 读他人日志 → 拒绝 EPERM(Permission)
//!    - 非特权托管 agent 经 fork 子进程调用 Request::Logs 读他人日志 → PPid 祖先链识别并拒绝 EPERM
//!    - 托管 agent 读自身日志 → 允许
//!    - privileged=true 服务 agent 读他人日志 → 允许
//! 3. 非 root UID/GID 降权(root 运行环境实测 uid=65534 gid=65534;非 root 环境诚实跳过)

mod common;

use abi::{AgentSpec, Quota};
use std::os::unix::fs::PermissionsExt;

#[test]
fn m10_logs_auth_and_sandbox() {
    let dir = std::env::temp_dir().join(format!("rongos-m10-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_dir = dir.join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();

    let sock = dir.join("agentd.sock");
    let rt_path = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_RUNTIME_STATE", &rt_path);
    std::env::set_var("RONGOS_AGENT_LOG_DIR", &log_dir);
    common::boot_server(&dir);

    // 1. 基础日志采集(stdout + stderr)、0600 权限、tail_lines 与 ESRCH
    let sh_bundle = dir.join("sh-bundle");
    std::fs::create_dir_all(&sh_bundle).unwrap();
    common::copy_shell_fixture(&sh_bundle.join("sh"));
    std::fs::write(sh_bundle.join("manifest.toml"), "name = \"m10-echo\"\nentry = \"sh\"\n").unwrap();
    let script1 = dir.join("t1.sh");
    std::fs::write(&script1, "echo m10-line-1\necho m10-line-2\necho m10-stderr-3 >&2\n").unwrap();

    let aid1 = librongos::spawn(&AgentSpec {
        bundle_path: sh_bundle.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec![script1.to_string_lossy().into_owned()], ..Default::default()
    })
    .unwrap();
    let st1 = librongos::wait(aid1).unwrap();
    assert_eq!(st1.code, Some(0));

    let full = librongos::logs(aid1, 0).unwrap();
    assert!(full.contains("m10-line-1\n"), "应包含 stdout 首行: {full:?}");
    assert!(full.contains("m10-stderr-3\n"), "应包含 stderr 末行: {full:?}");
    let tail1 = librongos::logs(aid1, 1).unwrap();
    assert_eq!(tail1, "m10-stderr-3\n");

    let mode = std::fs::metadata(log_dir.join(format!("{aid1}.log"))).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "日志文件权限必须收紧为 0600");
    assert_eq!(librongos::logs(999, 10), Err(librongos::AbiError::NoSuchAgent));

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("skip Linux-only SO_PEERCRED PID/PPid authorization checks on non-Linux host");
        std::env::remove_var("RONGOS_SOCK");
        std::env::remove_var("RONGOS_RUNTIME_STATE");
        std::env::remove_var("RONGOS_AGENT_LOG_DIR");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    // 2. D1 安全回归:复用本测试二进制作为托管 agent 入口(零外部工具依赖,双架构/CI 通用)
    let self_exe = std::env::current_exe().unwrap();

    // 2a. 非特权同级 agent(直接调用 + fork 子进程调用)读 aid1 日志均须被 EPERM 拒绝,读自身日志允许
    let peer_bundle = dir.join("peer-bundle");
    std::fs::create_dir_all(&peer_bundle).unwrap();
    std::fs::copy(&self_exe, peer_bundle.join("agent")).unwrap();
    std::fs::write(peer_bundle.join("manifest.toml"), "name = \"m10-peer\"\nentry = \"agent\"\n").unwrap();

    std::env::set_var("M10_TARGET_AID", aid1.to_string());
    std::env::set_var("M10_EXPECT_ALLOW", "0");
    let aid_peer = librongos::spawn(&AgentSpec {
        bundle_path: peer_bundle.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["--exact".into(), "m10_child_logs_auth_helper".into(), "--ignored".into(), "--nocapture".into()],
        ..Default::default()
    })
    .unwrap();
    let st_peer = librongos::wait(aid_peer).unwrap();
    let peer_logs = librongos::logs(aid_peer, 200).unwrap_or_default();
    assert_eq!(st_peer.code, Some(0), "非特权 agent 鉴权回归子进程失败:\n{peer_logs}");

    // 2b. privileged=true 服务 agent 读 aid1 日志必须放行
    let priv_bundle = dir.join("priv-bundle");
    std::fs::create_dir_all(&priv_bundle).unwrap();
    std::fs::copy(&self_exe, priv_bundle.join("agent")).unwrap();
    std::fs::write(
        priv_bundle.join("manifest.toml"),
        "name = \"m10-priv\"\nentry = \"agent\"\nprivileged = true\n",
    )
    .unwrap();

    std::env::set_var("M10_EXPECT_ALLOW", "1");
    let aid_priv = librongos::spawn(&AgentSpec {
        bundle_path: priv_bundle.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["--exact".into(), "m10_child_logs_auth_helper".into(), "--ignored".into(), "--nocapture".into()],
        ..Default::default()
    })
    .unwrap();
    let st_priv = librongos::wait(aid_priv).unwrap();
    let priv_logs = librongos::logs(aid_priv, 200).unwrap_or_default();
    assert_eq!(st_priv.code, Some(0), "privileged 服务 agent 读日志验证失败:\n{priv_logs}");

    // 3. 非 root UID/GID 降权(仅 root 运行环境可调 setgid/setuid)
    if unsafe { libc::geteuid() } == 0 {
        let uid_bundle = dir.join("uid-bundle");
        std::fs::create_dir_all(&uid_bundle).unwrap();
        common::copy_shell_fixture(&uid_bundle.join("sh"));
        std::fs::write(
            uid_bundle.join("manifest.toml"),
            "name = \"m10-uid\"\nentry = \"sh\"\nrun_uid = 65534\nrun_gid = 65534\n",
        )
        .unwrap();
        let script_uid = dir.join("t_uid.sh");
        std::fs::write(&script_uid, "echo uid=$(id -u) gid=$(id -g)\n").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&uid_bundle, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&script_uid, std::fs::Permissions::from_mode(0o644)).unwrap();

        let aid_uid = librongos::spawn(&AgentSpec {
            bundle_path: uid_bundle.to_string_lossy().into_owned(),
            parent: 0,
            quota: Quota::unspecified(),
            inherit: false,
            priority: 0,
            args: vec![script_uid.to_string_lossy().into_owned()], ..Default::default()
        })
        .unwrap();
        let st_uid = librongos::wait(aid_uid).unwrap();
        assert_eq!(st_uid.code, Some(0));
        let uid_log = librongos::logs(aid_uid, 10).unwrap();
        assert!(uid_log.contains("uid=65534 gid=65534"), "应降权为 65534:65534, 实际: {uid_log:?}");
    }

    std::env::remove_var("M10_TARGET_AID");
    std::env::remove_var("M10_EXPECT_ALLOW");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_SOCK");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn m10_child_logs_auth_helper() {
    let Ok(target_str) = std::env::var("M10_TARGET_AID") else {
        return;
    };
    let target_aid: abi::Aid = target_str.parse().unwrap();
    let expect_allow = std::env::var("M10_EXPECT_ALLOW").ok().as_deref() == Some("1");
    let is_grandchild = std::env::var("M10_GRANDCHILD").ok().as_deref() == Some("1");

    let res = librongos::logs(target_aid, 10);
    if expect_allow {
        let text = res.expect("privileged agent 应允许读取他人日志");
        assert!(text.contains("m10-line-1"), "应读到目标日志内容: {text:?}");
    } else {
        assert_eq!(
            res,
            Err(librongos::AbiError::Permission),
            "非特权托管 agent(grandchild={is_grandchild}) 读他人日志必须返回 EPERM, 实际: {res:?}"
        );
    }

    // 托管 agent 自身应始终允许读自己的日志
    if !is_grandchild {
        if let Some(me) = librongos::self_aid() {
            println!("self-log-marker-{me}");
            let _ = librongos::logs(me, 10).expect("托管 agent 读取自身日志应允许");
        }
        // 非特权路径追加验证:fork 子进程后再调 Request::Logs,PPid 祖先链同样必须拦截
        if !expect_allow {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .env("M10_GRANDCHILD", "1")
                .args(["--exact", "m10_child_logs_auth_helper", "--ignored", "--nocapture"])
                .status()
                .unwrap();
            assert!(status.success(), "fork 子进程越权读日志拦截验证失败: {status}");
        }
    }
}
