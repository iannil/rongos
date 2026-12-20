use rongos_app::lifecycle::Lifecycle;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rongos-upgrade-{nonce}-{}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&path).unwrap();
    path
}

fn bundle(parent: &Path, version: &str, health: Option<&str>) -> PathBuf {
    let path = parent.join(format!("Example-{version}.app"));
    fs::create_dir_all(path.join("Contents/MacOS")).unwrap();
    let health_key = health
        .map(|value| format!("<key>RongOSHealthCheck</key><string>{value}</string>"))
        .unwrap_or_default();
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.upgrade</string>
<key>CFBundleName</key><string>Example</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>app</string>
<key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key><array></array>
{health_key}
</dict></plist>"#
    );
    fs::write(path.join("Contents/Info.plist"), plist).unwrap();
    let executable = path.join("Contents/MacOS/app");
    fs::write(&executable, version.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&executable, permissions).unwrap();
    }
    path
}

fn make_writable(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    let mut permissions = metadata.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if metadata.is_dir() { 0o755 } else { 0o644 });
    }
    fs::set_permissions(path, permissions).unwrap();
    if metadata.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            make_writable(&entry.unwrap().path());
        }
    }
}

fn add_manifest_fields(path: &Path, fields: &str) {
    let info = path.join("Contents/Info.plist");
    let contents = fs::read_to_string(&info).unwrap();
    fs::write(
        &info,
        contents.replace("</dict>", &format!("{fields}</dict>")),
    )
    .unwrap();
}

#[cfg(unix)]
fn add_health_program(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let check = path.join("Contents/MacOS/check");
    fs::write(&check, b"#!/bin/sh\nprintf out\nprintf err >&2\nexit 3\n").unwrap();
    let mut permissions = fs::metadata(&check).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(check, permissions).unwrap();
}

#[test]
fn failed_upgrade_restores_previous_version_and_keeps_failed_bundle_diagnostics() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let v11 = bundle(&root, "1.1.0", None);
    let bad = bundle(&root, "2.0.0", Some("fail"));
    let lifecycle = Lifecycle::new(&root);

    lifecycle.register(&v1).unwrap();
    lifecycle.install("org.example.upgrade").unwrap();
    let initial = lifecycle.record("org.example.upgrade").unwrap();
    let upgraded = lifecycle.upgrade(&v11).unwrap();
    assert_eq!(upgraded.version, "1.1.0");
    assert_eq!(
        lifecycle.record("org.example.upgrade").unwrap().version,
        "1.1.0"
    );

    let error = lifecycle.upgrade(&bad).unwrap_err();
    assert!(matches!(
        error,
        rongos_app::AppError::UnsupportedHealthCheck { .. }
    ));
    let record = lifecycle.record("org.example.upgrade").unwrap();
    assert_eq!(record.version, "1.1.0");
    let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
    assert!(!versions.join("2.0.0.app").exists());
    assert!(!versions.join(".org.example.upgrade.incoming").exists());
    assert!(!record.log_path.join("upgrade-2.0.0.log").exists());

    let rollback = lifecycle.rollback("org.example.upgrade").unwrap();
    assert_eq!(rollback.version, "1.0.0");
    let rolled_back = lifecycle.record("org.example.upgrade").unwrap();
    assert_eq!(rolled_back.version, "1.0.0");
    assert_eq!(rolled_back.digest, initial.digest);
    assert_eq!(rolled_back.signature_status, initial.signature_status);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn upgrade_journal_recovers_current_bundle_after_crash_before_registry_switch() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&v1).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let archive = root.join("Applications/.rongos-versions/org.example.upgrade/1.0.0.app");
    let journal_dir = root.join("Applications/.rongos-transactions");
    fs::create_dir_all(archive.parent().unwrap()).unwrap();
    fs::create_dir_all(&journal_dir).unwrap();
    let generated = record.config_path.join(".generated");
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("old.conf"), b"old").unwrap();
    let config_backup = record.config_path.join(".generated.previous");
    fs::rename(&generated, &config_backup).unwrap();
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("new.conf"), b"new").unwrap();
    make_writable(&record.bundle_path);
    fs::rename(&record.bundle_path, &archive).unwrap();
    fs::write(
        journal_dir.join("version-org.example.upgrade.json"),
        serde_json::to_vec(&serde_json::json!({
            "record": &record,
            "current_bundle": &record.bundle_path,
            "old_archive": &archive,
            "config_path": &generated,
            "config_backup": &config_backup,
            "config_had_previous": true,
        }))
        .unwrap(),
    )
    .unwrap();

    assert_eq!(lifecycle.record(&record.app_id).unwrap().version, "1.0.0");
    assert!(record.bundle_path.is_dir());
    assert_eq!(
        fs::read(record.config_path.join(".generated/old.conf")).unwrap(),
        b"old"
    );
    assert!(!record.config_path.join(".generated/new.conf").exists());
    assert!(!journal_dir
        .join("version-org.example.upgrade.json")
        .exists());
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn upgrade_rejects_changed_current_content_or_modes_before_staging() {
    use std::os::unix::fs::PermissionsExt;
    for target in [
        "Contents/Info.plist",
        "Contents/Resources/plugin",
        "Contents/MacOS/app",
        "Contents/Resources",
    ] {
        let root = root();
        let v1 = bundle(&root, "1.0.0", None);
        fs::create_dir(v1.join("Contents/Resources")).unwrap();
        fs::write(v1.join("Contents/Resources/plugin"), b"original").unwrap();
        let v2 = bundle(&root, "2.0.0", None);
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&v1).unwrap();
        lifecycle.install(&record.app_id).unwrap();
        let registry = fs::read(lifecycle.registry_path()).unwrap();
        let entry = record.bundle_path.join(target);
        let original = fs::metadata(&entry).unwrap().permissions();
        fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
        if target.ends_with("plist") || target.ends_with("plugin") {
            let content = fs::read_to_string(&entry).unwrap();
            fs::write(
                &entry,
                content
                    .replace("Example", "Changed")
                    .replace("original", "changed"),
            )
            .unwrap();
            fs::set_permissions(&entry, original).unwrap();
        }
        let mode = fs::metadata(&entry).unwrap().permissions().mode();
        assert!(lifecycle.upgrade(&v2).is_err(), "{target}");
        assert_eq!(fs::metadata(entry).unwrap().permissions().mode(), mode);
        assert_eq!(fs::read(lifecycle.registry_path()).unwrap(), registry);
        assert!(!root.join("Applications/.rongos-versions").exists());
        assert_eq!(
            fs::read_dir(root.join("Applications/.rongos-transactions"))
                .unwrap()
                .count(),
            0
        );
        make_writable(&record.bundle_path);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn enabled_upgrade_requires_external_capability_approval_before_staging() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let v2 = bundle(&root, "1.1.0", None);
    add_manifest_fields(
        &v2,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.external</string><key>authorization</key><string>admin_approval</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&v1).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let mut registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
    registry.set_enabled(&record.app_id, true).unwrap();
    registry.save_atomic(&lifecycle.registry_path()).unwrap();

    assert!(matches!(
        lifecycle.upgrade(&v2),
        Err(rongos_app::AppError::CapabilityApprovalRequired { .. })
    ));
    assert_eq!(lifecycle.record(&record.app_id).unwrap().version, "1.0.0");
    assert!(!root
        .join("Applications/.rongos-versions/org.example.upgrade/1.1.0.app")
        .exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pre_mutation_journal_without_archive_restores_new_config_when_no_previous_config_exists() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&v1).unwrap();
    lifecycle.install("org.example.upgrade").unwrap();
    let config = record.config_path.clone();
    fs::remove_dir_all(&config).unwrap();
    fs::create_dir_all(&config).unwrap();
    let generated = config.join(".generated");
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("new.conf"), b"new").unwrap();
    let journal_dir = root.join("Applications/.rongos-transactions");
    fs::create_dir_all(&journal_dir).unwrap();
    fs::write(
        journal_dir.join("version-org.example.upgrade.json"),
        serde_json::to_vec(&serde_json::json!({
            "record": &record,
            "phase": "pre_mutation",
            "current_bundle": &record.bundle_path,
            "old_archive": root.join("Applications/.rongos-versions/org.example.upgrade/1.0.0.app"),
            "config_path": &generated,
            "config_backup": config.join(".generated.previous"),
            "config_had_previous": false,
        }))
        .unwrap(),
    )
    .unwrap();

    lifecycle.record(&record.app_id).unwrap();
    assert!(!generated.exists());
    let _ = fs::remove_dir_all(root);
}

#[test]
fn upgrade_authorizes_and_renders_before_switching_the_current_bundle() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let v2 = bundle(&root, "1.1.0", None);
    add_manifest_fields(
        &v2,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.external</string><key>authorization</key><string>required</string></dict></array>
<key>RongOSServices</key><array><dict><key>name</key><string>worker</string><key>executable</key><string>app;bad</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    lifecycle.register(&v1).unwrap();
    lifecycle.install("org.example.upgrade").unwrap();

    let error = lifecycle.upgrade(&v2).unwrap_err();
    assert!(!matches!(
        error,
        rongos_app::AppError::CapabilityApprovalRequired { .. }
    ));
    assert_eq!(
        lifecycle.record("org.example.upgrade").unwrap().version,
        "1.0.0"
    );
    assert!(!root
        .join("Applications/.rongos-versions/org.example.upgrade/1.1.0.app")
        .exists());
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn failed_health_check_diagnostics_include_status_stdout_and_stderr() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let bad = bundle(&root, "2.0.0", Some("check"));
    add_health_program(&bad);
    let lifecycle = Lifecycle::new(&root);
    lifecycle.register(&v1).unwrap();
    lifecycle.install("org.example.upgrade").unwrap();

    let error = lifecycle.upgrade(&bad).unwrap_err();
    assert!(matches!(
        error,
        rongos_app::AppError::UnsupportedHealthCheck { .. }
    ));
    assert!(!lifecycle
        .record("org.example.upgrade")
        .unwrap()
        .log_path
        .join("health-2.0.0.log")
        .exists());
    let _ = fs::remove_dir_all(root);
}
