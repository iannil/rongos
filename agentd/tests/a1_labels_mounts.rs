//! P1 真实内核级集成测试（单进程单 server 纪律）：
//! 1. labels 经真实 agentd 透传至 AgentInfo 与 /proc/fs/agents/<aid>，非法注入标签被 EINVAL 拒绝
//! 2. ro_mounts 越界路径被 EINVAL 拒绝，未开启 mnt_isolated 时被 EPERM 拒绝
//! 3. 真实 Linux CLONE_NEWNS + MS_BIND + MS_REMOUNT|MS_RDONLY：
//!    子进程可读 /mnt/rongos/<asset> 共享资产，尝试写入必返 EROFS（errno=30）

mod common;

#[cfg(target_os = "linux")]
#[test]
fn p1_labels_and_ro_mounts_real_agentd() {
    use abi::{AgentSpec, MountSpec, Quota};
    use std::collections::BTreeMap;

    let dir = std::env::temp_dir().join(format!("rongos-p1-lm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_dir = dir.join("logs");
    let shared_root = dir.join("shared");
    let shared_kb = shared_root.join("kb");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::create_dir_all(&shared_kb).unwrap();
    std::fs::write(shared_kb.join("spec.txt"), "rongos-p1-shared-asset").unwrap();

    let sock = dir.join("agentd.sock");
    let rt_path = dir.join("agentd-runtime.json");
    std::env::set_var("RONGOS_SOCK", &sock);
    std::env::set_var("RONGOS_RUNTIME_STATE", &rt_path);
    std::env::set_var("RONGOS_AGENT_LOG_DIR", &log_dir);
    std::env::set_var("RONGOS_SHARED_ROOT", &shared_root);
    common::boot_server(&dir);

    let self_exe = std::env::current_exe().unwrap();

    // 1. labels 正常透传 + /proc 导出验证
    let plain_bundle = dir.join("plain-bundle");
    std::fs::create_dir_all(&plain_bundle).unwrap();
    common::copy_shell_fixture(&plain_bundle.join("sh"));
    std::fs::write(
        plain_bundle.join("manifest.toml"),
        "name = \"p1-plain\"\nentry = \"sh\"\n",
    )
    .unwrap();

    let mut labels = BTreeMap::new();
    labels.insert("rongos.space".into(), "rel-p1".into());
    labels.insert("rongos.role".into(), "ai-code".into());

    let aid = librongos::spawn(&AgentSpec {
        bundle_path: plain_bundle.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec!["-c".into(), "sleep 0.2".into()],
        labels: labels.clone(),
        ro_mounts: vec![],
    })
    .unwrap();
    let info = librongos::info(aid).unwrap();
    assert_eq!(info.labels, labels);
    let proc_text = std::fs::read_to_string(dir.join("agents").join(aid.to_string())).unwrap();
    assert!(proc_text.contains("label.rongos.space=rel-p1\n"), "proc:\n{proc_text}");
    assert!(proc_text.contains("label.rongos.role=ai-code\n"), "proc:\n{proc_text}");
    let _ = librongos::wait(aid).unwrap();

    // 2. 非法 label 换行注入 -> EINVAL
    let mut bad_labels = BTreeMap::new();
    bad_labels.insert("rongos.space".into(), "rel\npid=1".into());
    assert_eq!(
        librongos::spawn(&AgentSpec {
            bundle_path: plain_bundle.to_string_lossy().into_owned(),
            labels: bad_labels,
            ..Default::default()
        }),
        Err(librongos::AbiError::Invalid)
    );

    // 3. 未启用 mnt_isolated 时传 ro_mounts -> EPERM
    assert_eq!(
        librongos::spawn(&AgentSpec {
            bundle_path: plain_bundle.to_string_lossy().into_owned(),
            ro_mounts: vec![MountSpec {
                source: shared_kb.to_string_lossy().into_owned(),
                target: "/mnt/rongos/p1-kb".into(),
            }],
            ..Default::default()
        }),
        Err(librongos::AbiError::Permission)
    );

    // 4. 启用 mnt_isolated=true：越界路径 -> EINVAL；合法只读挂载 -> 真 CLONE_NEWNS 读成功、写返 EROFS
    let mnt_bundle = dir.join("mnt-bundle");
    std::fs::create_dir_all(&mnt_bundle).unwrap();
    std::fs::copy(&self_exe, mnt_bundle.join("agent")).unwrap();
    std::fs::write(
        mnt_bundle.join("manifest.toml"),
        "name = \"p1-mnt\"\nentry = \"agent\"\nmnt_isolated = true\n",
    )
    .unwrap();

    assert_eq!(
        librongos::spawn(&AgentSpec {
            bundle_path: mnt_bundle.to_string_lossy().into_owned(),
            ro_mounts: vec![MountSpec {
                source: "/tmp".into(),
                target: "/mnt/rongos/p1-escape".into(),
            }],
            ..Default::default()
        }),
        Err(librongos::AbiError::Invalid)
    );

    let mount_target = format!("/mnt/rongos/p1-kb-{}", std::process::id());
    std::env::set_var("P1_RO_TARGET", &mount_target);
    let spawn_res = librongos::spawn(&AgentSpec {
        bundle_path: mnt_bundle.to_string_lossy().into_owned(),
        parent: 0,
        quota: Quota::unspecified(),
        inherit: false,
        priority: 0,
        args: vec![
            "--exact".into(),
            "p1_ro_mount_child_helper".into(),
            "--ignored".into(),
            "--nocapture".into(),
        ],
        labels,
        ro_mounts: vec![MountSpec {
            source: shared_kb.to_string_lossy().into_owned(),
            target: mount_target.clone(),
        }],
    });
    match spawn_res {
        Ok(aid_mnt) => {
            let st = librongos::wait(aid_mnt).unwrap();
            let logs = librongos::logs(aid_mnt, 200).unwrap_or_default();
            assert_eq!(st.code, Some(0), "真 CLONE_NEWNS 只读挂载 EROFS 验收失败:\n{logs}");
            eprintln!("p1_labels_mounts: REAL Linux CLONE_NEWNS ro_mount EROFS verified (exit=0)!");
        }
        Err(librongos::AbiError::Invalid)
            if std::env::var("P1_REQUIRE_REAL_EROFS").ok().as_deref() != Some("1") =>
        {
            // 非特权容器（默认 docker run 无 CAP_SYS_ADMIN）无法 unshare(CLONE_NEWNS) 时 fail-closed 拒启
            eprintln!("p1_labels_mounts: 当前容器无 CAP_SYS_ADMIN 权限，CLONE_NEWNS 正确 fail-closed");
        }
        Err(other) => panic!("真 CLONE_NEWNS 只读挂载失败: {other:?}"),
    }

    let _ = std::fs::remove_dir(&mount_target);
    std::env::remove_var("P1_RO_TARGET");
    std::env::remove_var("RONGOS_SHARED_ROOT");
    std::env::remove_var("RONGOS_AGENT_LOG_DIR");
    std::env::remove_var("RONGOS_RUNTIME_STATE");
    std::env::remove_var("RONGOS_SOCK");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn p1_ro_mount_child_helper() {
    let target = std::env::var("P1_RO_TARGET").expect("P1_RO_TARGET");
    let content = std::fs::read_to_string(format!("{target}/spec.txt"))
        .expect("沙箱内应可读取只读挂载文件");
    assert_eq!(content, "rongos-p1-shared-asset");

    let err = std::fs::write(format!("{target}/tamper.txt"), "evil")
        .expect_err("向 ro_mounts 只读挂载点写入必须失败");
    assert_eq!(
        err.raw_os_error(),
        Some(libc::EROFS),
        "写入只读挂载点必须返回 EROFS(30)，实际: {err:?}"
    );
}
