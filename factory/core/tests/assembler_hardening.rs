//! C4 回归：组装只产出文件，不在宿主执行任何命令；标识符过白名单；
//! 旧产物在失败时保留、成功时原子替换；符号链接与未晋升构件被拒。

use factory_core::assembler::assemble;
use factory_core::assets::{AssetCatalog, AssetKind, AssetRecord};
use factory_core::lines::{
    AssemblyError, AssemblyPlan, ComponentSummary, DeployTarget, DeploymentManifest, LineKind,
};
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

    // 第二个构件已晋升但物理目录缺失：失败时旧产物原样保留
    promote(&mut e, "integ-mqtt");
    let err = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap_err();
    assert!(is_invalid(err), "构件目录缺失必须报错");
    assert_eq!(std::fs::read_to_string(out.join("old.txt")).unwrap(), "old");
    assert!(out.join("run.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.tmp").exists(), "临时目录必须清理");

    // 补上目录后成功：旧产物被整体替换
    component_dir(&e, "integ-mqtt", "#!/bin/sh\n");
    let res = assemble(&plan(&["biz-sensor", "integ-mqtt"]), &e.catalog, &e.shared, &e.dist).unwrap();
    assert!(!out.join("old.txt").exists());
    assert_eq!(res.manifest.components.len(), 2);
    assert!(out.join("components/integ-mqtt/hook.sh").is_file());
    assert!(!e.dist.join(".edge-iot-hub.old").exists());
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
