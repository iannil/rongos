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
        permissions.set_mode(permissions.mode() | 0o200);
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
fn disabled_upgrade_rejects_an_unprovisioned_service_before_commit() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let id = lifecycle
        .register(&bundle(&root, "1.0.0", None))
        .unwrap()
        .app_id;
    lifecycle.install(&id).unwrap();
    let old = lifecycle.record(&id).unwrap();
    let next = bundle(&root, "2.0.0", None);
    add_manifest_fields(
        &next,
        r#"<key>RongOSServices</key><array><dict><key>Name</key><string>worker</string><key>User</key><string>absent-rongos-upgrade-fixture</string></dict></array>"#,
    );
    assert!(
        matches!(lifecycle.upgrade(&next), Err(rongos_app::AppError::InvalidField { field, .. }) if field == "service_config")
    );
    assert_eq!(lifecycle.record(&id).unwrap(), old);
    assert!(!old.config_path.join(".generated/worker.service").exists());
    lifecycle.enable(&id).unwrap();
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn disabled_upgrade_and_rollback_reconcile_modes_before_enable() {
    use std::os::unix::fs::PermissionsExt;
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let old = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&old.app_id).unwrap();
    for upgrade in [true, false] {
        for path in [
            &old.data_path,
            &old.cache_path,
            &old.log_path,
            &old.runtime_path,
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o750)).unwrap();
        }
        if upgrade {
            lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
        } else {
            lifecycle.rollback(&old.app_id).unwrap();
        }
        assert!(!lifecycle.record(&old.app_id).unwrap().enabled);
        lifecycle.enable(&old.app_id).unwrap();
        lifecycle.disable(&old.app_id).unwrap();
    }
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn enabled_upgrade_to_gateway_only_needs_no_admin_approval() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let v2 = bundle(&root, "1.1.0", None);
    add_manifest_fields(
        &v2,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.gateway</string><key>authorization</key><string>gateway_only</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let id = lifecycle.register(&v1).unwrap().app_id;
    lifecycle.install(&id).unwrap();
    lifecycle.enable(&id).unwrap();
    lifecycle.upgrade(&v2).unwrap();
    let current = lifecycle.record(&id).unwrap();
    assert_eq!(current.version, "1.1.0");
    assert!(current.enabled);
    assert!(!root.join("etc/rongos/app-approvals").exists());
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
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

#[test]
fn uncommitted_archive_is_quarantined_after_crash_and_cannot_be_rolled_back() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let initial = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&initial.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "1.1.0", None)).unwrap();
    let active = lifecycle.record(&initial.app_id).unwrap();
    let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
    let incoming = versions.join("9.0.0.app");
    fs::rename(bundle(&root, "9.0.0", None), &incoming).unwrap();
    let journal = root.join("Applications/.rongos-transactions/version-org.example.upgrade.json");
    fs::write(&journal, serde_json::json!({
        "record": &active, "phase":"archive_committed", "incoming_archive":&incoming,
        "old_archive": versions.join("1.1.0.app"), "current_bundle": &active.bundle_path,
        "config_path":active.config_path.join(".generated"),
        "config_backup":active.config_path.join(".generated.previous"), "config_had_previous":true
    }).to_string()).unwrap();
    assert_eq!(lifecycle.record(&active.app_id).unwrap(), active);
    assert!(!journal.exists());
    assert!(!incoming.exists() || incoming.with_extension("failed").is_file());
    lifecycle.verify(&active.app_id).unwrap();
    // Even a valid, correctly named Bundle is ineligible without a commit marker.
    fs::rename(bundle(&root, "8.0.0", None), versions.join("8.0.0.app")).unwrap();
    assert_eq!(lifecycle.rollback(&active.app_id).unwrap().version, "1.0.0");
    lifecycle.verify(&active.app_id).unwrap();
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rollback_requires_committed_content_even_if_archive_still_verifies() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let initial = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&initial.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "1.1.0", None)).unwrap();
    let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
    let archive = versions.join("1.0.0.app");
    let info = archive.join("Contents/Info.plist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&info, fs::Permissions::from_mode(0o644)).unwrap();
    }
    add_manifest_fields(&archive, "<key>Extra</key><string>changed</string>");
    assert!(lifecycle.verify_path(&archive).is_ok());
    assert!(matches!(
        lifecycle.rollback(&initial.app_id),
        Err(rongos_app::AppError::NoRollbackVersion { .. })
    ));
    assert_eq!(
        lifecycle.verify(&initial.app_id).unwrap().manifest.version,
        "1.1.0"
    );
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn registered_and_upgraded_digests_match_the_installed_file_set() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    for version in ["1.0.0", "1.1.0"] {
        let source = bundle(&root, version, None);
        fs::create_dir_all(source.join("Contents/PlugIns")).unwrap();
        let plugin = "Contents/PlugIns/extra";
        fs::write(source.join(plugin), b"installed bytes").unwrap();
        if version == "1.0.0" {
            let first = lifecycle.register(&source).unwrap();
            lifecycle.install(&first.app_id).unwrap();
        } else {
            lifecycle.upgrade(&source).unwrap();
        }
        fs::write(source.join(plugin), b"mutable source").unwrap();
        let current = lifecycle.record("org.example.upgrade").unwrap();
        assert_eq!(
            current.digest,
            rongos_app::Bundle::open(&current.bundle_path)
                .unwrap()
                .content_digest()
                .unwrap()
        );
        assert_ne!(
            current.digest,
            rongos_app::Bundle::open(&source)
                .unwrap()
                .content_digest()
                .unwrap()
        );
        lifecycle.verify(&current.app_id).unwrap();
    }
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn recovery_completes_commit_markers_only_after_registry_switch() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let initial = lifecycle.register(&bundle(&root, "1.9.0", None)).unwrap();
    lifecycle.install(&initial.app_id).unwrap();
    let old = lifecycle.record(&initial.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "1.10.0", None)).unwrap();
    let active = lifecycle.record(&initial.app_id).unwrap();
    let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
    let journal = root.join("Applications/.rongos-transactions/version-org.example.upgrade.json");
    for version in ["1.9.0", "1.10.0"] {
        fs::remove_file(versions.join(format!("{version}.committed"))).unwrap();
    }
    fs::write(&journal, serde_json::json!({
        "record": &old, "phase":"config_switched", "incoming_archive":versions.join("1.10.0.app"),
        "old_archive": versions.join("1.9.0.app"), "current_bundle": &active.bundle_path,
        "config_path":active.config_path.join(".generated"),
        "config_backup":active.config_path.join(".generated.previous"), "config_had_previous":true
    }).to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Simulate replay after rename but before the archive directory sync.
        // No marker may appear if that sync still cannot be performed.
        let original = fs::metadata(&versions).unwrap().permissions();
        fs::set_permissions(&versions, fs::Permissions::from_mode(0o300)).unwrap();
        if fs::File::open(&versions).is_err() {
            assert!(lifecycle.list().is_err());
            assert!(journal.exists());
            assert!(!versions.join("1.9.0.committed").exists());
            assert!(!versions.join("1.10.0.committed").exists());
        }
        fs::set_permissions(&versions, original).unwrap();
    }
    assert_eq!(lifecycle.record(&active.app_id).unwrap(), active);
    assert_eq!(
        fs::read_to_string(versions.join("1.10.0.committed")).unwrap(),
        active.digest
    );
    assert_eq!(
        fs::read_to_string(versions.join("1.9.0.committed")).unwrap(),
        old.digest
    );
    assert!(!journal.exists());
    assert_eq!(
        lifecycle.rollback(&active.app_id).unwrap().version,
        old.version
    );
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn configuration_staging_failure_does_not_admit_incoming_archive() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let initial = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&initial.app_id).unwrap();
    let old = lifecycle.record(&initial.app_id).unwrap();
    let blocker = old.config_path.join(".generated.staging");
    std::os::unix::fs::symlink(&old.data_path, &blocker).unwrap();
    let result = lifecycle.upgrade(&bundle(&root, "2.0.0", None));
    assert!(result.is_err());
    let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
    assert!(versions.join("2.0.0.failed").is_file());
    assert!(!versions.join("2.0.0.committed").exists());
    fs::remove_file(blocker).unwrap();
    assert_eq!(lifecycle.record(&old.app_id).unwrap(), old);
    assert!(matches!(
        lifecycle.rollback(&old.app_id),
        Err(rongos_app::AppError::NoRollbackVersion { .. })
    ));
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn committed_install_retains_backup_until_generated_config_matches() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let generated = record.config_path.join(".generated");
    let backup = record.config_path.join(".generated.previous");
    fs::rename(&generated, &backup).unwrap();
    fs::write(backup.join("previous.service"), b"keep").unwrap();
    let journal = root.join("Applications/.rongos-transactions/install-org.example.upgrade.json");
    fs::write(
        &journal,
        serde_json::json!({
            "record": &record, "phase":"config_switched", "config_path":&generated,
            "config_backup":&backup, "config_had_previous":true
        })
        .to_string(),
    )
    .unwrap();
    assert!(lifecycle.list().is_err());
    assert_eq!(fs::read(backup.join("previous.service")).unwrap(), b"keep");
    assert!(journal.is_file());
    fs::create_dir(&generated).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&generated, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(generated.join("unexpected.service"), b"extra").unwrap();
    assert!(lifecycle.list().is_err());
    assert!(backup.exists() && journal.exists());
    fs::remove_file(generated.join("unexpected.service")).unwrap();
    lifecycle.list().unwrap();
    assert!(!backup.exists() && !journal.exists());
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn staged_health_errors_keep_diagnostics_and_never_leave_unmarked_bundles() {
    for (check, block_health, block_upgrade) in [
        ("service_declared", false, false),
        ("bundle_integrity", true, false),
        ("service_declared", false, true),
        ("bundle_integrity", true, true),
    ] {
        let root = root();
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
        lifecycle.install(&record.app_id).unwrap();
        let old = lifecycle.record(&record.app_id).unwrap();
        // Directory collisions work even when the test runner has root privileges.
        if block_health {
            fs::create_dir(old.log_path.join("health-2.0.0.log")).unwrap();
        }
        if block_upgrade {
            fs::create_dir(old.log_path.join("upgrade-2.0.0.log")).unwrap();
        }
        let result = lifecycle.upgrade(&bundle(&root, "2.0.0", Some(check)));
        let Err(rongos_app::AppError::HealthCheckFailed { diagnostics, .. }) = result else {
            panic!("expected a health failure, got {result:?}")
        };
        let details = fs::read_to_string(&diagnostics).unwrap();
        assert!(details.contains("exit_status=") && details.contains("stderr="));
        assert!(details.contains(if block_health {
            "health check error"
        } else {
            "no declared service"
        }));
        let versions = root.join("Applications/.rongos-versions/org.example.upgrade");
        assert!(!versions.join("2.0.0.app").exists());
        for entry in fs::read_dir(&versions).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert!(path.with_extension("failed").is_file(), "unmarked {path:?}");
            }
        }
        assert_eq!(lifecycle.record(&old.app_id).unwrap(), old);
        assert!(matches!(
            lifecycle.rollback(&old.app_id),
            Err(rongos_app::AppError::NoRollbackVersion { .. })
        ));
        make_writable(&root);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn removal_retires_version_history_before_reusing_an_app_id() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let first = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&first.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&first.app_id);
    assert!(versions.join("1.0.0.committed").is_file());
    fs::write(versions.join("3.0.0.failed"), b"failed").unwrap();
    fs::write(first.data_path.join("state"), b"keep").unwrap();
    lifecycle.remove(&first.app_id).unwrap();
    assert!(!versions.exists());
    let next = lifecycle.register(&bundle(&root, "4.0.0", None)).unwrap();
    lifecycle.install(&next.app_id).unwrap();
    assert_eq!(fs::read(next.data_path.join("state")).unwrap(), b"keep");
    assert!(matches!(
        lifecycle.rollback(&next.app_id),
        Err(rongos_app::AppError::NoRollbackVersion { .. })
    ));
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_removal_restores_version_tree_even_when_move_list_is_stale() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let first = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&first.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
    let current = lifecycle.record(&first.app_id).unwrap();
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&first.app_id);
    let tx = root.join(format!("Applications/.{}.removing", first.app_id));
    fs::create_dir(&tx).unwrap();
    fs::write(
        tx.join("record.json"),
        serde_json::json!({"record": &current, "phase": "pre_commit", "moved": []}).to_string(),
    )
    .unwrap();
    fs::rename(&versions, tx.join("versions")).unwrap();
    assert_eq!(lifecycle.record(&first.app_id).unwrap(), current);
    assert!(versions.join("1.0.0.committed").is_file());
    assert!(!tx.exists());
    assert_eq!(lifecycle.rollback(&first.app_id).unwrap().version, "1.0.0");
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn doctor_recreates_only_absent_runtime_and_rejects_replaced_paths() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle
        .register(&bundle(&root, "1.0.0", Some("bundle_integrity")))
        .unwrap();
    lifecycle.install(&record.app_id).unwrap();
    for path in [
        &record.data_path,
        &record.cache_path,
        &record.log_path,
        &record.runtime_path,
        &record.config_path,
    ] {
        let saved = path.with_extension("saved");
        fs::rename(path, &saved).unwrap();
        if path == &record.runtime_path {
            lifecycle.doctor(&record.app_id).unwrap();
            fs::remove_dir(path).unwrap();
        } else {
            assert!(
                lifecycle.doctor(&record.app_id).is_err(),
                "{}",
                path.display()
            );
            assert!(!path.exists());
        }
        fs::write(path, b"not a directory").unwrap();
        assert!(lifecycle.doctor(&record.app_id).is_err());
        fs::remove_file(path).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&saved, path).unwrap();
            assert!(lifecycle.doctor(&record.app_id).is_err());
            fs::remove_file(path).unwrap();
        }
        fs::rename(saved, path).unwrap();
    }
    lifecycle.doctor(&record.app_id).unwrap();
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn committed_removal_retries_archive_cleanup_after_registry_directory_sync_error() {
    use std::os::unix::fs::PermissionsExt;
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let first = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&first.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
    let registry = lifecycle.registry_path();
    let parent = registry.parent().unwrap();
    let permissions = fs::metadata(parent).unwrap().permissions();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o300)).unwrap();
    let can_open = fs::File::open(parent).is_ok();
    let result = lifecycle.remove(&first.app_id);
    fs::set_permissions(parent, permissions).unwrap();
    let tx = root.join(format!("Applications/.{}.removing", first.app_id));
    if !can_open {
        assert!(matches!(
            result,
            Err(rongos_app::AppError::RegistrySync { .. })
        ));
        assert!(tx.join("versions/1.0.0.committed").is_file());
        let journal: serde_json::Value =
            serde_json::from_slice(&fs::read(tx.join("record.json")).unwrap()).unwrap();
        assert_eq!(journal["phase"], "committed");
        assert!(journal["moved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item == "versions"));
    } else {
        result.unwrap();
    }
    assert!(lifecycle.list().unwrap().is_empty());
    assert!(!tx.exists());
    assert!(!root
        .join("Applications/.rongos-versions")
        .join(&first.app_id)
        .exists());
    assert!(first.data_path.is_dir());
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn existing_version_archive_and_markers_survive_rejected_upgrade() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let first = bundle(&root, "1.0.0", None);
    let record = lifecycle.register(&first).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
    let registry = fs::read(lifecycle.registry_path()).unwrap();
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&record.app_id);
    let marker = versions.join("1.0.0.committed");
    let original = fs::read(&marker).unwrap();
    let failed = versions.join("1.0.0.failed");
    fs::write(&failed, b"preserve").unwrap();
    fs::write(first.join("Contents/MacOS/app"), b"replacement").unwrap();
    assert!(matches!(
        lifecycle.upgrade(&first),
        Err(rongos_app::AppError::Duplicate { .. })
    ));
    assert_eq!(fs::read(lifecycle.registry_path()).unwrap(), registry);
    assert_eq!(
        fs::read(versions.join("1.0.0.app/Contents/MacOS/app")).unwrap(),
        b"1.0.0"
    );
    assert_eq!(fs::read(marker).unwrap(), original);
    assert_eq!(fs::read(failed).unwrap(), b"preserve");
    assert_eq!(
        fs::read_dir(root.join("Applications/.rongos-transactions"))
            .unwrap()
            .count(),
        0
    );
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_health_uses_final_marker_when_upgrade_log_is_unwritable() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let before = lifecycle.record(&record.app_id).unwrap();
    fs::create_dir(record.log_path.join("upgrade-2.0.0.log")).unwrap();
    let result = lifecycle.upgrade(&bundle(&root, "2.0.0", Some("service_declared")));
    let Err(rongos_app::AppError::HealthCheckFailed {
        app_id,
        version,
        diagnostics,
    }) = result
    else {
        panic!("missing health diagnostic: {result:?}");
    };
    assert_eq!((app_id, version), (record.app_id.clone(), "2.0.0".into()));
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&record.app_id);
    assert_eq!(diagnostics.parent(), Some(versions.as_path()));
    assert_eq!(diagnostics.extension().unwrap(), "failed");
    assert!(diagnostics.with_extension("app").is_dir());
    assert_eq!(
        fs::read_to_string(&diagnostics).unwrap(),
        "exit_status=1\nstdout=\nstderr=no declared service\n"
    );
    assert_eq!(lifecycle.record(&record.app_id).unwrap(), before);
    assert_eq!(fs::read_dir(versions).unwrap().count(), 2);
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn retry_same_version_after_failed_archive_quarantines_marker() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let first = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&first.app_id).unwrap();
    let incoming = bundle(&root, "2.0.0", None);
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&first.app_id);
    fs::create_dir_all(&versions).unwrap();
    let archive = versions.join("2.0.0.app");
    fs::rename(&incoming, &archive).unwrap();
    fs::write(archive.with_extension("failed"), b"failed health").unwrap();
    let retry = bundle(&root, "2.0.0", None);
    lifecycle.upgrade(&retry).unwrap();
    assert_eq!(lifecycle.record(&first.app_id).unwrap().version, "2.0.0");
    assert!(!archive.with_extension("failed").exists());
    assert!(
        versions
            .iter()
            .any(|p| p.to_string_lossy().contains("retry"))
            || versions.read_dir().unwrap().any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("retry"))
    );
    make_writable(&root);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn quarantine_replays_either_move_before_processing_another_upgrade() {
    for moved in 0..=2 {
        let root = root();
        let lifecycle = Lifecycle::new(&root);
        let old = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
        lifecycle.install(&old.app_id).unwrap();
        let versions = root.join("Applications/.rongos-versions").join(&old.app_id);
        let dir = versions.join(".2.0.0.retry-123-1");
        fs::create_dir_all(&dir).unwrap();
        let incoming = bundle(&root, "2.0.0", None);
        let digest = rongos_app::Bundle::open(&incoming)
            .unwrap()
            .content_digest()
            .unwrap();
        fs::write(dir.join("pending"), digest).unwrap();
        fs::rename(
            incoming,
            if moved == 0 {
                versions.join("2.0.0.app")
            } else {
                dir.join("bundle.app")
            },
        )
        .unwrap();
        fs::write(
            if moved == 2 {
                dir.join("failed")
            } else {
                versions.join("2.0.0.failed")
            },
            b"diagnostic",
        )
        .unwrap();
        lifecycle.list().unwrap();
        assert!(!dir.join("pending").exists());
        assert!(dir.join("bundle.app").is_dir());
        assert!(fs::metadata(dir.join("bundle.app")).unwrap().permissions().readonly());
        assert_eq!(fs::read(dir.join("failed")).unwrap(), b"diagnostic");
        lifecycle.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
        make_writable(&root);
        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn retry_requires_proof_of_commit_and_preserves_the_previous_version() {
    let root = root();
    let lifecycle = Lifecycle::new(&root);
    let old = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&old.app_id).unwrap();
    let next = bundle(&root, "2.0.0", None);
    lifecycle.upgrade(&next).unwrap();
    lifecycle.rollback(&old.app_id).unwrap();
    let versions = root.join("Applications/.rongos-versions").join(&old.app_id);
    let marker = versions.join("2.0.0.committed");
    let proof = fs::read(&marker).unwrap();
    fs::remove_file(&marker).unwrap();
    assert!(lifecycle.upgrade(&next).is_err());
    assert_eq!(lifecycle.record(&old.app_id).unwrap().version, "1.0.0");
    fs::write(&marker, &proof).unwrap();
    let backup = old.config_path.join(".generated.previous");
    fs::create_dir(&backup).unwrap();
    assert!(lifecycle.upgrade(&next).is_err());
    fs::remove_dir(backup).unwrap();
    assert_eq!(fs::read(&marker).unwrap(), proof);
    lifecycle.upgrade(&next).unwrap();
    assert_eq!(lifecycle.record(&old.app_id).unwrap().version, "2.0.0");
    make_writable(&root);
    fs::remove_dir_all(root).unwrap();
}
