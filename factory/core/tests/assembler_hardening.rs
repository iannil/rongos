//! C4 回归：组装只产出文件，不在宿主执行任何命令；标识符过白名单；
//! 旧产物在失败时保留、成功时原子替换；符号链接与未晋升构件被拒。

use factory_core::assembler::assemble;
use factory_core::assets::{AssetCatalog, AssetKind, AssetRecord};
use factory_core::lines::{
    AssemblyError, AssemblyPlan, ComponentSummary, DeployTarget, DeploymentManifest, LineKind,
};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

struct Env {
    dir: PathBuf,
    shared: PathBuf,
    dist: PathBuf,
    catalog: AssetCatalog,
}

fn new_env(name: &str) -> Env {
    let dir = std::env::temp_dir().join(format!("rongos-assembler-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let shared = dir.join("shared");
    let dist = dir.join("dist");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::create_dir_all(&dist).unwrap();
    Env { dir, shared, dist, catalog: AssetCatalog::default() }
}

fn record(id: &str, rel_path: &str) -> AssetRecord {
    AssetRecord {
        id: id.into(),
        kind: AssetKind::Component,
        name: id.into(),
        version: "1.0.0".into(),
        rel_path: rel_path.into(),
        source_line: "component".into(),
        space_id: String::new(),
        shared_verified: false,
        tags: vec![],
    }
}

fn plan(ids: &[&str]) -> AssemblyPlan {
    AssemblyPlan {
        app_id: "edge-iot-hub".into(),
        space_id: "proj-a".into(),
        line: LineKind::Component,
        component_asset_ids: ids.iter().map(|s| s.to_string()).collect(),
        target: DeployTarget::EdgeArm64,
    }
}

/// 建一个只有 hook.sh 的构件目录
fn component_dir(env: &Env, id: &str, hook: &str) {
    let dir = env.shared.join("components").join(id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hook.sh"), hook).unwrap();
}

/// 注册构件并晋升
fn promote(env: &mut Env, id: &str) {
    env.catalog.register(record(id, &format!("components/{id}"))).unwrap();
    env.catalog.promote(id).unwrap();
}

fn is_invalid(err: AssemblyError) -> bool {
    matches!(err, AssemblyError::Invalid(_))
}

#[test]
fn assembles_a_static_package_and_never_runs_it() {
    let mut e = new_env("static");
    let marker = e.dir.join("marker");
    let hook = format!("#!/bin/sh\ntouch {}\n", marker.display());
    let hook_len = hook.len() as u64;
    component_dir(&e, "biz-sensor", &hook);
    std::fs::write(e.shared.join("components/biz-sensor/data.bin"), vec![7u8; 100]).unwrap();
    promote(&mut e, "biz-sensor");

    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);
    assert!(out.join("run.sh").is_file());
    assert!(out.join("deployment.manifest.json").is_file());
    assert!(out.join("components/biz-sensor/hook.sh").is_file());
    assert!(out.join("components/biz-sensor/data.bin").is_file());
    assert_eq!(
        res.manifest.components,
        vec![ComponentSummary {
            id: "biz-sensor".into(),
            version: "1.0.0".into(),
            files: 2,
            bytes: hook_len + 100,
        }]
    );
    assert!(!marker.exists(), "宿主不得执行构件脚本");

    let run = std::fs::read_to_string(out.join("run.sh")).unwrap();
    assert!(run.contains("sh \"$DIR/components/biz-sensor/hook.sh\" \"$MODE\""), "{run}");
    assert!(run.contains("app_healthy=edge-iot-hub target=EdgeArm64 ab_rollback=true"), "{run}");

    let on_disk: DeploymentManifest =
        serde_json::from_str(&std::fs::read_to_string(out.join("deployment.manifest.json")).unwrap()).unwrap();
    assert_eq!(on_disk, res.manifest);
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn injected_asset_id_is_rejected_even_when_it_bypassed_register() {
    let mut e = new_env("inject");
    let evil_id = "x\"; touch pwned; echo \"";
    component_dir(&e, "evil", "#!/bin/sh\n");
    // 绕过 register 直接写目录，模拟被篡改的状态快照
    let mut rec = record(evil_id, "components/evil");
    rec.shared_verified = true;
    e.catalog.assets.insert(evil_id.into(), rec);

    let err = assemble(&plan(&[evil_id]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "带引号的资产 ID 必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    assert!(!e.dir.join("pwned").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn app_id_traversal_creates_nothing_outside_the_dist_root() {
    let mut e = new_env("traversal");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let mut p = plan(&["biz-sensor"]);
    p.app_id = "../../evil".into();

    let err = assemble(&p, &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "穿越的 app_id 必须被拒");
    assert!(!e.dir.parent().unwrap().join("evil").exists());
    assert!(!e.dist.join("evil").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn failed_reassembly_keeps_the_old_package_and_success_replaces_it() {
    let mut e = new_env("atomic");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);
    std::fs::write(out.join("old.txt"), "old").unwrap();

    // 第二个构件物理目录存在但含符号链接：第一个构件已复制进临时目录之后才失败，
    // 失败不能退回到预检路径上
    component_dir(&e, "integ-mqtt", "#!/bin/sh\n");
    let leak = e.shared.join("components/integ-mqtt/leak");
    std::os::unix::fs::symlink("/etc/passwd", &leak).unwrap();
    promote(&mut e, "integ-mqtt");
    let err = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    let msg = err.to_string();
    assert!(is_invalid(err), "构件内的符号链接必须报错");
    assert!(msg.contains("符号链接或特殊文件"), "{msg}");
    assert_eq!(std::fs::read_to_string(out.join("old.txt")).unwrap(), "old");
    assert!(out.join("run.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.tmp").exists(), "临时目录必须清理");

    // 去掉符号链接后成功：旧产物被整体替换
    std::fs::remove_file(&leak).unwrap();
    let res = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap();
    assert!(!out.join("old.txt").exists());
    assert_eq!(res.manifest.components.len(), 2);
    assert!(out.join("components/integ-mqtt/hook.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.old").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn stale_old_package_is_restored_when_the_next_assembly_fails() {
    let mut e = new_env("recover-old");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");

    // 上次运行在两次 rename 之间崩溃：只剩 .{app_id}.old，产物目录不存在
    let old = e.dist.join(".edge-iot-hub.old");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("old.txt"), "old").unwrap();

    // 这次组装在临时目录装到一半才失败
    std::os::unix::fs::symlink("/etc/passwd", e.shared.join("components/biz-sensor/leak")).unwrap();
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件内的符号链接必须报错");

    let app = e.dist.join("edge-iot-hub");
    assert_eq!(
        std::fs::read_to_string(app.join("old.txt")).unwrap(),
        "old",
        "失败后旧产物必须被恢复回产物目录"
    );
    assert!(!old.exists(), "恢复后不得再残留 .{{app_id}}.old");
    assert!(!e.dist.join(".edge-iot-hub.tmp").exists(), "临时目录必须清理");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn stale_old_package_is_dropped_when_the_next_assembly_succeeds() {
    let mut e = new_env("recover-both");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);

    // 残留的 .{app_id}.old 与产物目录同时存在
    let old = e.dist.join(".edge-iot-hub.old");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("stale.txt"), "stale").unwrap();

    assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    assert!(!old.exists(), "组装成功后残留的 .{{app_id}}.old 必须清理");
    assert!(out.join("run.sh").is_file(), "新产物必须就位");
    assert!(out.join("deployment.manifest.json").is_file());
    assert!(!out.join("stale.txt").exists(), "残留旧产物的内容不得混进新产物");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn symlinks_and_unverified_components_are_rejected() {
    // 构件内含符号链接
    let mut e = new_env("symlink");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    std::os::unix::fs::symlink("/etc/passwd", e.shared.join("components/biz-sensor/leak")).unwrap();
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件内的符号链接必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);

    // 构件根是符号链接
    let mut e = new_env("symlink-root");
    let real = e.dir.join("elsewhere");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("hook.sh"), "#!/bin/sh\n").unwrap();
    std::fs::create_dir_all(e.shared.join("components")).unwrap();
    std::os::unix::fs::symlink(&real, e.shared.join("components/biz-sensor")).unwrap();
    promote(&mut e, "biz-sensor");
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件根是符号链接必须被拒");
    let _ = std::fs::remove_dir_all(&e.dir);

    // 未晋升
    let mut e = new_env("unverified");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    e.catalog.register(record("biz-sensor", "components/biz-sensor")).unwrap();
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "未晋升构件必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn setuid_component_file_is_rejected() {
    let mut e = new_env("setuid");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    let data = e.shared.join("components/biz-sensor/data.bin");
    std::fs::write(&data, vec![7u8; 16]).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o6755)).unwrap();
    promote(&mut e, "biz-sensor");

    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    let msg = err.to_string();
    assert!(is_invalid(err), "带 setuid/setgid 位的构件文件必须被拒");
    assert!(msg.contains("setuid/setgid"), "{msg}");
    assert!(
        !e.dist.join("edge-iot-hub").join("run.sh").exists(),
        "被拒的组装不得留下产物入口脚本"
    );
    assert!(!e.dist.join(".edge-iot-hub.tmp").exists(), "临时目录必须清理");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn world_writable_component_file_is_normalized_in_the_package() {
    let mut e = new_env("perm");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    let data = e.shared.join("components/biz-sensor/data.bin");
    std::fs::write(&data, vec![7u8; 16]).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o666)).unwrap();
    promote(&mut e, "biz-sensor");

    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let out = PathBuf::from(&res.output_dir);
    let mode = std::fs::symlink_metadata(out.join("components/biz-sensor/data.bin"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o644, "全局可写的构件文件复制后必须归一为 0644");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn dist_root_symlink_is_rejected_and_nothing_is_written_through_it() {
    let mut e = new_env("distlink");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");

    // dist 换成指向空间之外目录的符号链接，里面预置一个 victim 目录
    let outside = e.dir.join("outside");
    std::fs::create_dir_all(outside.join("victim")).unwrap();
    std::fs::write(outside.join("victim").join("keep.txt"), "keep").unwrap();
    std::fs::remove_dir(&e.dist).unwrap();
    std::os::unix::fs::symlink(&outside, &e.dist).unwrap();

    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "dist_root 是符号链接必须被拒");
    assert_eq!(
        std::fs::read_to_string(outside.join("victim").join("keep.txt")).unwrap(),
        "keep",
        "符号链接指向的目录内容必须原样保留"
    );
    let mut entries: Vec<String> = std::fs::read_dir(&outside)
        .unwrap()
        .map(|en| en.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(entries, vec!["victim".to_string()], "不得经符号链接写出任何条目");
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn component_dsl_valid_custom_entrypoint_is_wired_into_run_sh() {
    let mut e = new_env("dsl-ok");
    let dir = e.shared.join("components").join("biz-sensor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("entry.sh"), "#!/bin/sh\necho dsl_ok\n").unwrap();
    std::fs::write(
        dir.join("component-dsl.toml"),
        r#"
[metadata]
id = "biz-sensor"
name = "传感器构件"
version = "1.0.0"

[behaviors]
entrypoint = "entry.sh"
"#,
    )
    .unwrap();
    promote(&mut e, "biz-sensor");

    let res = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
    let run = std::fs::read_to_string(PathBuf::from(&res.output_dir).join("run.sh")).unwrap();
    assert!(
        run.contains("sh \"$DIR/components/biz-sensor/entry.sh\" \"$MODE\""),
        "{run}"
    );
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn assembled_entry_preserves_every_verified_execution_bit() {
    use factory_core::assembler::component_digest;
    let mut e = new_env("entry-mask");
    component_dir(&e, "biz-sensor", "#!/bin/sh\nexit 0\n");
    promote(&mut e, "biz-sensor");
    let source = e.shared.join("components/biz-sensor");
    for mode in [0o644, 0o744, 0o654, 0o645, 0o755] {
        std::fs::set_permissions(source.join("hook.sh"), std::fs::Permissions::from_mode(mode)).unwrap();
        let expected = component_digest(&source).unwrap();
        let built = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap();
        let app = PathBuf::from(&built.output_dir);
        assert_eq!(component_digest(&app.join("components/biz-sensor")).unwrap(), expected, "{mode:o}");
        assert_eq!(component_digest(&source).unwrap(), expected);
        assert_eq!(app.join("run.sh").metadata().unwrap().permissions().mode() & 0o111, 0o111);
    }
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn component_original_digest_binds_the_execution_mask() {
    use factory_core::assembler::component_digest;
    let e = new_env("exec-mask");
    let helper = e.shared.join("helper");
    std::fs::write(&helper, b"exit 0").unwrap();
    let mut digests = std::collections::BTreeSet::new();
    for mode in [0o644, 0o755, 0o744, 0o654, 0o645] {
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(digests.insert(component_digest(&e.shared).unwrap()), "{mode:o}");
    }
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn component_directory_digest_is_stable_and_rejects_linked_roots() {
    use factory_core::assembler::component_digest;
    let e = new_env("directory-digest");
    let one = e.shared.join("one");
    let two = e.shared.join("two");
    for dir in [&one, &two] {
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("nested/data"), b"data").unwrap();
        std::fs::write(dir.join("hook.sh"), b"hook").unwrap();
    }
    let digest = component_digest(&one).unwrap();
    assert_eq!(component_digest(&two).unwrap(), digest);
    std::fs::rename(two.join("nested/data"), two.join("nested/else")).unwrap();
    assert_ne!(component_digest(&two).unwrap(), digest);
    std::fs::hard_link(one.join("hook.sh"), two.join("alias")).unwrap();
    assert!(component_digest(&one).is_err());
    std::fs::remove_file(two.join("alias")).unwrap();
    std::os::unix::fs::symlink(&one, e.shared.join("alias")).unwrap();
    assert!(component_digest(&e.shared.join("alias")).is_err());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn component_version_must_match_dsl_and_reject_intermediate_symlinks() {
    let mut e = new_env("version-mismatch");
    component_dir(&e, "biz-sensor", "#!/bin/sh\n");
    promote(&mut e, "biz-sensor");
    let dir = e.shared.join("components/biz-sensor");
    std::fs::write(dir.join("component-dsl.toml"), r#"
[metadata]
id = "biz-sensor"
name = "sensor"
version = "2.0.0"
[behaviors]
entrypoint = "hook.sh"
"#).unwrap();
    let build = || assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist);
    assert!(build().is_err(), "不能用声明 2.0.0 的目录组装 1.0.0");
    std::fs::remove_file(dir.join("component-dsl.toml")).unwrap();
    std::fs::rename(e.shared.join("components"), e.shared.join("elsewhere")).unwrap();
    std::os::unix::fs::symlink("elsewhere", e.shared.join("components")).unwrap();
    assert!(build().is_err(), "中间路径不能通过链接替换登记的目录");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}

#[test]
fn component_dsl_mismatch_traversal_and_missing_entrypoint_are_rejected() {
    // metadata.id 与资产 ID 不一致
    let mut e = new_env("dsl-mismatch");
    let dir = e.shared.join("components").join("biz-sensor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hook.sh"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        dir.join("component-dsl.toml"),
        r#"
[metadata]
id = "other-id"
name = "传感器构件"
version = "1.0.0"

[behaviors]
entrypoint = "hook.sh"
"#,
    )
    .unwrap();
    promote(&mut e, "biz-sensor");
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "metadata.id 不一致必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);

    // entrypoint 路径穿越
    let mut e = new_env("dsl-traversal");
    let dir = e.shared.join("components").join("biz-sensor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hook.sh"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        dir.join("component-dsl.toml"),
        r#"
[metadata]
id = "biz-sensor"
name = "传感器构件"
version = "1.0.0"

[behaviors]
entrypoint = "../evil.sh"
"#,
    )
    .unwrap();
    promote(&mut e, "biz-sensor");
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "entrypoint 路径穿越必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);

    // entrypoint 声明的文件不存在
    let mut e = new_env("dsl-missing");
    let dir = e.shared.join("components").join("biz-sensor");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("hook.sh"), "#!/bin/sh\n").unwrap();
    std::fs::write(
        dir.join("component-dsl.toml"),
        r#"
[metadata]
id = "biz-sensor"
name = "传感器构件"
version = "1.0.0"

[behaviors]
entrypoint = "absent.sh"
"#,
    )
    .unwrap();
    promote(&mut e, "biz-sensor");
    let err = assemble(&plan(&["biz-sensor"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "entrypoint 文件缺失必须被拒");
    assert!(!e.dist.join("edge-iot-hub").exists());
    let _ = std::fs::remove_dir_all(&e.dir);
}
