use rongos_app::lifecycle::Lifecycle;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn root(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rongos-lifecycle-{name}-{nonce}-{}",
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
<key>CFBundleIdentifier</key><string>org.example.lifecycle</string>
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
    fs::write(&executable, b"app").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&executable, permissions).unwrap();
    }
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn make_writable(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    let mut permissions = metadata.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if metadata.is_dir() {
            0o755
        } else if permissions.mode() & 0o111 != 0 {
            0o755
        } else {
            0o644
        });
    }
    fs::set_permissions(path, permissions).unwrap();
    if metadata.is_dir() {
        for entry in fs::read_dir(path).unwrap() {
            make_writable(&entry.unwrap().path());
        }
    }
}

fn add_manifest_fields(path: &Path, fields: &str) {
    make_writable(path);
    let info = path.join("Contents/Info.plist");
    let contents = fs::read_to_string(&info).unwrap();
    fs::write(
        &info,
        contents.replace("</dict>", &format!("{fields}</dict>")),
    )
    .unwrap();
}

#[test]
fn lifecycle_keeps_install_separate_from_enable_and_preserves_data_on_remove() {
    let root = root("install");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);

    let record = lifecycle.register(&bundle_path).unwrap();
    assert_eq!(record.app_id, "org.example.lifecycle");
    lifecycle.verify(&record.app_id).unwrap();
    lifecycle.install(&record.app_id).unwrap();

    let stored = lifecycle.record(&record.app_id).unwrap();
    assert!(!stored.enabled);
    assert_eq!(stored.service_state, "installed");
    assert!(stored.data_path.is_dir());
    assert!(stored.config_path.is_dir());
    assert!(stored.cache_path.is_dir());
    assert!(stored.log_path.is_dir());
    assert!(stored.runtime_path.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for path in [
            &stored.data_path,
            &stored.config_path,
            &stored.cache_path,
            &stored.log_path,
            &stored.runtime_path,
        ] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }
    fs::write(stored.data_path.join("state.json"), b"keep").unwrap();

    lifecycle.enable(&record.app_id).unwrap();
    assert!(lifecycle.record(&record.app_id).unwrap().enabled);
    lifecycle.disable(&record.app_id).unwrap();
    assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
    make_writable(&record.bundle_path);
    lifecycle.remove(&record.app_id).unwrap();
    assert!(stored.data_path.join("state.json").is_file());
    assert!(lifecycle.record(&record.app_id).is_err());
    cleanup(&root);
}

#[test]
fn enable_reverifies_the_bundle_before_changing_state() {
    let root = root("enable-verify");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    make_writable(&record.bundle_path);
    fs::write(record.bundle_path.join("Contents/MacOS/app"), b"tampered").unwrap();

    assert!(lifecycle.enable(&record.app_id).is_err());
    assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
    cleanup(&root);
}

#[test]
fn enable_requires_persisted_admin_approval() {
    let root = root("admin-approval");
    let bundle_path = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &bundle_path,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.external</string><key>authorization</key><string>admin_approval</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    assert!(matches!(
        lifecycle.enable(&record.app_id),
        Err(rongos_app::AppError::CapabilityApprovalRequired { .. })
    ));
    cleanup(&root);
}

#[test]
fn gateway_only_enable_needs_no_approval_but_operations_require_gateway_routing() {
    use rongos_app::capability::ApprovalContext;

    let root = root("gateway-only");
    let source = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &source,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.gateway</string><key>authorization</key><string>gateway_only</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let id = lifecycle.register(&source).unwrap().app_id;
    lifecycle.install(&id).unwrap();
    lifecycle.enable(&id).unwrap();
    let approvals = root.join("etc/rongos/app-approvals");
    assert!(!approvals.exists());
    assert!(lifecycle
        .authorize_operation(&id, "network.gateway", ApprovalContext::admin_approved())
        .is_err());
    lifecycle
        .authorize_operation(&id, "network.gateway", ApprovalContext::via_gateway())
        .unwrap();

    // A malformed admin policy must be irrelevant to gateway-only activation.
    lifecycle.disable(&id).unwrap();
    fs::create_dir(&approvals).unwrap();
    fs::write(approvals.join(format!("{id}.json")), b"invalid").unwrap();
    lifecycle.enable(&id).unwrap();
    cleanup(&root);
}

#[test]
fn trusted_installation_context_allows_declared_automatic_capability() {
    let root = root("trusted-capability");
    let bundle_path = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &bundle_path,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>filesystem.read</string><key>authorization</key><string>automatic</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    assert!(lifecycle.install(&record.app_id).is_ok());
    assert!(!root.join("etc/rongos/app-approvals").exists());
    assert!(lifecycle.enable(&record.app_id).is_ok());
    cleanup(&root);
}

#[test]
fn stop_returns_unsupported_without_mutating_state() {
    let root = root("stop-supervisor");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.enable(&record.app_id).unwrap();
    let before = lifecycle.record(&record.app_id).unwrap();
    let error = lifecycle.stop(&record.app_id).unwrap_err();
    assert!(matches!(
        error,
        rongos_app::AppError::SupervisorUnavailable { .. }
    ));
    assert_eq!(
        lifecycle.record(&record.app_id).unwrap().service_state,
        before.service_state
    );
    cleanup(&root);
}

#[test]
fn launch_returns_unsupported_without_marking_the_app_running() {
    let root = root("supervisor");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.enable(&record.app_id).unwrap();

    let error = lifecycle.launch(&record.app_id).unwrap_err();
    assert!(matches!(
        error,
        rongos_app::AppError::SupervisorUnavailable { .. }
    ));
    assert_eq!(
        lifecycle.record(&record.app_id).unwrap().service_state,
        "enabled"
    );
    cleanup(&root);
}

#[test]
fn failed_reinstall_preserves_existing_mutable_directories() {
    let root = root("reinstall");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let stored = lifecycle.record(&record.app_id).unwrap();
    for path in [
        &stored.data_path,
        &stored.config_path,
        &stored.cache_path,
        &stored.log_path,
        &stored.runtime_path,
    ] {
        fs::write(path.join("sentinel"), b"keep").unwrap();
    }
    add_manifest_fields(
        &stored.bundle_path,
        r#"<key>RongOSServices</key><array><dict><key>Name</key><string>../unsafe</string></dict></array>"#,
    );

    assert!(lifecycle.install(&record.app_id).is_err());
    for path in [
        &stored.data_path,
        &stored.config_path,
        &stored.cache_path,
        &stored.log_path,
        &stored.runtime_path,
    ] {
        assert_eq!(fs::read(path.join("sentinel")).unwrap(), b"keep");
    }
    cleanup(&root);
}

#[test]
fn failed_directory_creation_does_not_remove_preexisting_siblings() {
    let root = root("reinstall-partial");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    let paths = rongos_app::AppPaths::for_id(&root, &record.app_id).unwrap();
    fs::create_dir_all(&paths.data).unwrap();
    fs::write(paths.data.join("sentinel"), b"keep").unwrap();
    fs::create_dir_all(&paths.config).unwrap();
    fs::create_dir_all(paths.cache.parent().unwrap()).unwrap();
    fs::write(&paths.cache, b"blocking-file").unwrap();

    assert!(lifecycle.install(&record.app_id).is_err());
    assert!(paths.data.is_dir());
    assert_eq!(fs::read(paths.data.join("sentinel")).unwrap(), b"keep");
    assert!(paths.config.is_dir());
    assert!(paths.cache.is_file());
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn symlinked_existing_path_ancestors_are_rejected() {
    use std::os::unix::fs::symlink;
    let root = root("ancestor-symlink");
    let bundle_path = bundle(&root, "1.0.0", None);
    let outside = root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, root.join("var")).unwrap();
    let lifecycle = Lifecycle::new(&root);

    let error = lifecycle.register(&bundle_path).unwrap_err();
    assert!(matches!(error, rongos_app::AppError::InvalidField { .. }));
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn bundle_copy_rejects_special_files() {
    use std::ffi::CString;
    let root = root("special-file");
    let bundle_path = bundle(&root, "1.0.0", None);
    let fifo = bundle_path.join("Contents/Resources.fifo");
    std::fs::create_dir_all(fifo.parent().unwrap()).unwrap();
    let fifo_c = CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let lifecycle = Lifecycle::new(&root);
    assert!(lifecycle.register(&bundle_path).is_err());
    cleanup(&root);
}

#[test]
fn existing_mutable_files_are_rejected_without_mutating_them() {
    let root = root("file-path");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    let paths = rongos_app::AppPaths::for_id(&root, &record.app_id).unwrap();
    fs::create_dir_all(paths.data.parent().unwrap()).unwrap();
    fs::write(&paths.data, b"data-file").unwrap();

    let error = lifecycle.install(&record.app_id).unwrap_err();
    assert!(
        matches!(error, rongos_app::AppError::InvalidField { field, .. } if field == "data_path")
    );
    assert_eq!(fs::read(paths.data).unwrap(), b"data-file");
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn existing_mutable_symlinks_are_rejected() {
    use std::os::unix::fs::symlink;
    let root = root("symlink-path");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    let paths = rongos_app::AppPaths::for_id(&root, &record.app_id).unwrap();
    let target = root.join("outside-data");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(paths.data.parent().unwrap()).unwrap();
    symlink(&target, &paths.data).unwrap();

    let error = lifecycle.install(&record.app_id).unwrap_err();
    assert!(
        matches!(error, rongos_app::AppError::InvalidField { field, .. } if field == "data_path")
    );
    assert!(fs::symlink_metadata(&paths.data)
        .unwrap()
        .file_type()
        .is_symlink());
    cleanup(&root);
}

#[test]
fn journal_recovery_restores_moved_paths_and_registry_on_later_invocation() {
    let root = root("journal-recovery");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let transaction = root
        .join("Applications")
        .join(format!(".{}.removing", record.app_id));
    fs::create_dir_all(&transaction).unwrap();
    fs::write(
        transaction.join("record.json"),
        serde_json::to_vec(&serde_json::json!({"record": &record, "phase": "pre_commit"})).unwrap(),
    )
    .unwrap();
    make_writable(&record.bundle_path);
    fs::rename(&record.bundle_path, transaction.join("bundle")).unwrap();
    for (name, path) in [
        ("config", &record.config_path),
        ("cache", &record.cache_path),
        ("log", &record.log_path),
        ("runtime", &record.runtime_path),
    ] {
        fs::rename(path, transaction.join(name)).unwrap();
    }
    let mut registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
    registry.apps.remove(&record.app_id);
    registry.save_atomic(&lifecycle.registry_path()).unwrap();

    let recovered = lifecycle.record(&record.app_id).unwrap();
    assert_eq!(recovered.app_id, record.app_id);
    assert!(record.bundle_path.is_dir());
    assert!(!transaction.exists());
    cleanup(&root);
}

#[test]
fn journal_recovery_restores_paths_when_registry_still_contains_the_app() {
    let root = root("journal-registry-present");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let transaction = root
        .join("Applications")
        .join(format!(".{}.removing", record.app_id));
    fs::create_dir_all(&transaction).unwrap();
    fs::write(
        transaction.join("record.json"),
        serde_json::to_vec(&serde_json::json!({"record": &record, "phase": "pre_commit"})).unwrap(),
    )
    .unwrap();
    make_writable(&record.bundle_path);
    fs::rename(&record.bundle_path, transaction.join("bundle")).unwrap();
    for (name, path) in [
        ("config", &record.config_path),
        ("cache", &record.cache_path),
        ("log", &record.log_path),
        ("runtime", &record.runtime_path),
    ] {
        fs::rename(path, transaction.join(name)).unwrap();
    }

    let recovered = lifecycle.record(&record.app_id).unwrap();
    assert_eq!(recovered.app_id, record.app_id);
    assert!(record.bundle_path.is_dir());
    assert!(!transaction.exists());
    cleanup(&root);
}

#[test]
fn committed_removal_journal_is_not_resurrected() {
    let root = root("journal-committed");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let transaction = root
        .join("Applications")
        .join(format!(".{}.removing", record.app_id));
    fs::create_dir_all(&transaction).unwrap();
    fs::write(
        transaction.join("record.json"),
        serde_json::to_vec(&serde_json::json!({"record": &record, "phase": "committed"})).unwrap(),
    )
    .unwrap();
    make_writable(&record.bundle_path);
    fs::rename(&record.bundle_path, transaction.join("bundle")).unwrap();
    for (name, path) in [
        ("config", &record.config_path),
        ("cache", &record.cache_path),
        ("log", &record.log_path),
        ("runtime", &record.runtime_path),
    ] {
        fs::rename(path, transaction.join(name)).unwrap();
    }
    let mut registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
    registry.apps.remove(&record.app_id);
    registry.save_atomic(&lifecycle.registry_path()).unwrap();

    assert!(matches!(
        lifecycle.record(&record.app_id),
        Err(rongos_app::AppError::UnknownApp { .. })
    ));
    assert!(!transaction.exists());
    cleanup(&root);
}

#[test]
fn recovery_keeps_the_journal_and_reports_restore_conflicts() {
    let root = root("journal-restore-conflict");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let transaction = root
        .join("Applications")
        .join(format!(".{}.removing", record.app_id));
    fs::create_dir_all(&transaction).unwrap();
    fs::write(
        transaction.join("record.json"),
        serde_json::to_vec(&serde_json::json!({"record": &record, "phase": "pre_commit"})).unwrap(),
    )
    .unwrap();
    fs::create_dir_all(transaction.join("bundle/Contents/MacOS")).unwrap();
    fs::copy(
        record.bundle_path.join("Contents/Info.plist"),
        transaction.join("bundle/Contents/Info.plist"),
    )
    .unwrap();
    fs::copy(
        record.bundle_path.join("Contents/MacOS/app"),
        transaction.join("bundle/Contents/MacOS/app"),
    )
    .unwrap();
    let mut registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
    registry.apps.remove(&record.app_id);
    registry.save_atomic(&lifecycle.registry_path()).unwrap();

    let error = lifecycle.record(&record.app_id).unwrap_err();
    assert!(
        matches!(error, rongos_app::AppError::InvalidField { field, .. } if field == "removal_transaction")
    );
    assert!(transaction.is_dir());
    let registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
    assert!(registry.apps.contains_key(&record.app_id));
    cleanup(&root);
}

#[test]
fn remove_restores_the_bundle_when_registry_commit_cannot_load() {
    let root = root("remove-recovery");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    fs::write(lifecycle.registry_path(), b"{").unwrap();

    assert!(lifecycle.remove(&record.app_id).is_err());
    assert!(record.bundle_path.is_dir());
    assert_eq!(fs::read(lifecycle.registry_path()).unwrap(), b"{");
    cleanup(&root);
}

#[test]
fn removal_reconciles_empty_and_stale_lists_with_actual_moves() {
    for moved in [vec![], vec!["bundle"]] {
        let root = root("partial-moves");
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
        lifecycle.install(&record.app_id).unwrap();
        let record = lifecycle.record(&record.app_id).unwrap();
        let tx = root.join(format!("Applications/.{}.removing", record.app_id));
        fs::create_dir(&tx).unwrap();
        fs::write(
            tx.join("record.json"),
            serde_json::json!({
                "record": &record, "phase": "pre_commit", "moved": moved
            })
            .to_string(),
        )
        .unwrap();
        fs::write(record.config_path.join("service.env"), b"preserve").unwrap();
        make_writable(&record.bundle_path);
        fs::rename(&record.bundle_path, tx.join("bundle")).unwrap();
        fs::rename(&record.config_path, tx.join("config")).unwrap();
        // Crash while writing the next journal snapshot, before atomic rename.
        fs::write(tx.join(".record.json.tmp-123-4"), b"{").unwrap();
        fs::remove_dir(&record.runtime_path).unwrap();
        for _ in 0..2 {
            lifecycle.verify(&record.app_id).unwrap();
            assert_eq!(
                fs::read(record.config_path.join("service.env")).unwrap(),
                b"preserve"
            );
            assert!(!record.runtime_path.exists());
            assert!(!tx.exists());
        }
        make_writable(&record.bundle_path);
        cleanup(&root);
    }
}

#[cfg(unix)]
#[test]
fn stale_removal_list_cannot_discard_a_dangling_leaf() {
    let root = root("dangling-move");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let tx = root.join(format!("Applications/.{}.removing", record.app_id));
    fs::create_dir(&tx).unwrap();
    let journal = tx.join("record.json");
    fs::write(
        &journal,
        serde_json::json!({
            "record": &record, "phase": "pre_commit", "moved": []
        })
        .to_string(),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("missing"), tx.join("cache")).unwrap();
    assert!(lifecycle.list().is_err());
    assert!(journal.is_file());
    assert!(tx.join("cache").is_symlink());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn removal_cannot_overwrite_stranded_artifacts_without_a_journal() {
    let root = root("stranded");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let tx = root.join(format!("Applications/.{}.removing", record.app_id));
    fs::create_dir_all(tx.join("config")).unwrap();
    let admin = tx.join("config/service.env");
    fs::write(&admin, b"preserve").unwrap();
    assert!(lifecycle.remove(&record.app_id).is_err());
    assert_eq!(fs::read(admin).unwrap(), b"preserve");
    assert!(record.bundle_path.is_dir());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn interrupted_first_install_only_removes_new_generated_files() {
    let root = root("first-install");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let generated = record.config_path.join(".generated");
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("new.service"), b"new").unwrap();
    let admin = record.config_path.join("service.env");
    fs::write(&admin, b"preserve").unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::write(&journal, serde_json::json!({
        "record": &record, "phase": "config_switched", "config_path": &generated,
        "config_backup": record.config_path.join(".generated.previous"), "config_had_previous": false
    }).to_string()).unwrap();
    assert_eq!(lifecycle.record(&record.app_id).unwrap(), record);
    assert!(!generated.exists());
    assert_eq!(fs::read(admin).unwrap(), b"preserve");
    assert!(!journal.exists());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn install_recovery_retains_missing_backup_journal_and_retries() {
    let root = root("missing-backup");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let generated = record.config_path.join(".generated");
    let backup = record.config_path.join(".generated.previous");
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("new.service"), b"new").unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::write(
        &journal,
        serde_json::json!({
            "record": &record, "phase": "config_switched", "config_path": &generated,
            "config_backup": &backup, "config_had_previous": true
        })
        .to_string(),
    )
    .unwrap();
    assert!(lifecycle.list().is_err());
    assert!(journal.is_file());
    assert!(generated.join("new.service").is_file());
    fs::create_dir(&backup).unwrap();
    fs::write(backup.join("old.service"), b"old").unwrap();
    lifecycle.list().unwrap();
    assert_eq!(fs::read(generated.join("old.service")).unwrap(), b"old");
    assert!(!journal.exists());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn manifest_architecture_aliases_are_canonical_before_registration() {
    for (alias, canonical) in [("amd64", "x86_64"), ("arm64", "aarch64")] {
        let root = root("canonical-arch");
        let input = bundle(&root, "1.0.0", None);
        let info = input.join("Contents/Info.plist");
        let xml = fs::read_to_string(&info).unwrap();
        fs::write(
            info,
            xml.replace(
                "<string>x86_64</string><string>aarch64</string>",
                &format!("<string>{alias}</string>"),
            ),
        )
        .unwrap();
        let lifecycle = Lifecycle::with_host_arch(&root, alias);
        let copy = lifecycle.verify_path(&input).unwrap();
        assert_eq!(copy.manifest.architectures, [canonical]);
        let record = lifecycle.register(&input).unwrap();
        assert_eq!(record.architecture, canonical);
        let persisted: serde_json::Value =
            serde_json::from_slice(&fs::read(lifecycle.registry_path()).unwrap()).unwrap();
        assert_eq!(persisted["apps"][&record.app_id]["architecture"], canonical);
        Lifecycle::with_host_arch(&root, canonical)
            .verify(&record.app_id)
            .unwrap();
        make_writable(&root);
        cleanup(&root);
    }
}

#[test]
fn arm64_only_bundle_binds_to_aarch64_and_round_trips() {
    let root = root("arch-alias");
    let path = bundle(&root, "1.0.0", Some("bundle_integrity"));
    let info = path.join("Contents/Info.plist");
    let plist = fs::read_to_string(&info).unwrap();
    fs::write(
        info,
        plist.replace(
            "<string>x86_64</string><string>aarch64</string>",
            "<string>arm64</string>",
        ),
    )
    .unwrap();
    let lifecycle = Lifecycle::with_host_arch(&root, "aarch64");
    let record = lifecycle.register(&path).unwrap();
    assert_eq!(record.architecture, "aarch64");
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.enable(&record.app_id).unwrap();
    Lifecycle::with_host_arch(&root, "arm64")
        .doctor(&record.app_id)
        .unwrap();
    let registry = lifecycle.registry_path();
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(&registry).unwrap()).unwrap();
    legacy["apps"][&record.app_id]["architecture"] = "arm64".into();
    fs::write(&registry, legacy.to_string()).unwrap();
    lifecycle.verify(&record.app_id).unwrap();
    lifecycle.disable(&record.app_id).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(registry).unwrap()).unwrap();
    assert_eq!(saved["apps"][&record.app_id]["architecture"], "aarch64");
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn prepared_install_recovers_backup_moved_before_phase_update() {
    let root = root("prepared-backup");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let generated = record.config_path.join(".generated");
    let backup = record.config_path.join(".generated.previous");
    fs::create_dir_all(&backup).unwrap();
    fs::write(backup.join("old.service"), b"old").unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::write(
        &journal,
        serde_json::json!({
            "record": &record, "phase": "prepared", "config_path": &generated,
            "config_backup": &backup, "config_had_previous": true
        })
        .to_string(),
    )
    .unwrap();
    lifecycle.list().unwrap();
    assert_eq!(fs::read(generated.join("old.service")).unwrap(), b"old");
    assert!(!journal.exists());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn failed_install_does_not_chmod_preexisting_directories() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("install-owner-failure");
    let path = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &path,
        r#"<key>RongOSServices</key><array><dict><key>Name</key><string>worker</string><key>User</key><string>nonexistent-rongos-fixture-user</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&path).unwrap();
    let paths = [
        &record.data_path,
        &record.config_path,
        &record.cache_path,
        &record.log_path,
        &record.runtime_path,
    ];
    let snapshot = || {
        paths.map(|path| {
            let metadata = fs::metadata(path).unwrap();
            (metadata.uid(), metadata.gid(), metadata.mode())
        })
    };
    for path in paths {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o750)).unwrap();
    }
    let before = snapshot();
    fs::write(record.config_path.join("service.env"), b"keep").unwrap();
    fs::set_permissions(
        record.config_path.join("service.env"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(lifecycle.install(&record.app_id).is_err());
    assert_eq!(snapshot(), before);
    assert_eq!(lifecycle.record(&record.app_id).unwrap(), record);
    assert_eq!(
        fs::read(record.config_path.join("service.env")).unwrap(),
        b"keep"
    );
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn reinstall_commit_failure_undoes_mode_changes_and_restores_previous_units() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("reinstall-commit");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let registry_path = lifecycle.registry_path();
    let mut registry = rongos_app::AppRegistry::load(&registry_path).unwrap();
    // Force failure preparing the new registry record after directory setup.
    registry.apps.get_mut(&record.app_id).unwrap().updated_at = u64::MAX;
    registry.save_atomic(&registry_path).unwrap();
    let before = fs::read(&registry_path).unwrap();
    let dirs = [
        &record.data_path,
        &record.cache_path,
        &record.log_path,
        &record.runtime_path,
        &record.config_path,
    ];
    for (path, mode) in dirs.into_iter().zip([0o751, 0o710, 0o750, 0o711, 0o740]) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let snapshot = || {
        dirs.map(|path| {
            let meta = fs::metadata(path).unwrap();
            (meta.uid(), meta.gid(), meta.mode() & 0o7777)
        })
    };
    let original = snapshot();
    let old = record.config_path.join(".generated/old.service");
    fs::write(&old, b"previous").unwrap();
    assert!(
        matches!(lifecycle.install(&record.app_id), Err(rongos_app::AppError::InvalidField {field, ..}) if field == "updated_at")
    );
    assert_eq!(snapshot(), original);
    assert_eq!(fs::read(&registry_path).unwrap(), before);
    assert_eq!(fs::read(old).unwrap(), b"previous");
    assert_eq!(
        fs::read_dir(root.join("Applications/.rongos-transactions"))
            .unwrap()
            .count(),
        0
    );
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn interrupted_reinstall_restores_original_directory_metadata_and_generated_units() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("metadata-recovery");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let record = lifecycle.record(&record.app_id).unwrap();
    let metadata = fs::metadata(&record.data_path).unwrap();
    let generated = record.config_path.join(".generated");
    let backup = record.config_path.join(".generated.previous");
    fs::rename(&generated, &backup).unwrap();
    fs::write(backup.join("old.service"), b"old").unwrap();
    fs::create_dir(&generated).unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::write(
        &journal,
        serde_json::json!({
            "record": &record, "phase": "config_switched", "config_path": &generated,
            "config_backup": &backup, "config_had_previous": true,
            "original_metadata": {"data": {"uid":metadata.uid(), "gid":metadata.gid(), "mode":0o751,
                "dev":metadata.dev(), "ino":metadata.ino()}}
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&record.data_path, fs::Permissions::from_mode(0o700)).unwrap();
    // A retry after config restoration must never chmod a replacement inode.
    let original = root.join("original-data");
    fs::rename(&record.data_path, &original).unwrap();
    fs::create_dir(&record.data_path).unwrap();
    fs::set_permissions(&record.data_path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(lifecycle.list().is_err());
    assert!(journal.is_file());
    assert_eq!(
        fs::metadata(&record.data_path).unwrap().mode() & 0o7777,
        0o700
    );
    fs::remove_dir(&record.data_path).unwrap();
    fs::rename(original, &record.data_path).unwrap();
    assert_eq!(lifecycle.record(&record.app_id).unwrap(), record);
    let restored = fs::metadata(&record.data_path).unwrap();
    assert_eq!(restored.mode() & 0o7777, 0o751);
    assert_eq!(
        (restored.uid(), restored.gid()),
        (metadata.uid(), metadata.gid())
    );
    assert_eq!(fs::read(generated.join("old.service")).unwrap(), b"old");
    assert!(!journal.exists());
    make_writable(&record.bundle_path);
    cleanup(&root);
}

#[test]
fn install_journal_recovers_config_before_registry_switch() {
    let root = root("install-journal");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    let transaction = root.join("Applications/.rongos-transactions");
    fs::create_dir_all(&transaction).unwrap();
    fs::create_dir_all(&record.config_path).unwrap();
    let generated = record.config_path.join(".generated");
    fs::create_dir_all(&generated).unwrap();
    fs::write(generated.join("new.conf"), b"new").unwrap();
    let backup = record.config_path.join(".generated.previous");
    fs::create_dir_all(&backup).unwrap();
    fs::write(backup.join("old.conf"), b"old-config").unwrap();
    fs::write(
        transaction.join("install-org.example.lifecycle.json"),
        serde_json::to_vec(&serde_json::json!({
            "record": &record,
            "config_path": &generated,
            "config_backup": &backup,
            "config_had_previous": true,
            "phase": "backup_created",
        }))
        .unwrap(),
    )
    .unwrap();

    lifecycle.record(&record.app_id).unwrap();
    assert_eq!(
        fs::read(record.config_path.join(".generated/old.conf")).unwrap(),
        b"old-config"
    );
    assert!(!transaction
        .join("install-org.example.lifecycle.json")
        .exists());
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn symlinked_transaction_root_is_rejected_before_registry_io() {
    use std::os::unix::fs::symlink;
    let root = root("transaction-root-symlink");
    fs::create_dir_all(root.join("Applications")).unwrap();
    let outside = root.join("outside-transactions");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, root.join("Applications/.rongos-transactions")).unwrap();
    let lifecycle = Lifecycle::new(&root);
    assert!(
        matches!(lifecycle.list(), Err(rongos_app::AppError::InvalidField { field, .. }) if field == "transaction_root")
    );
    cleanup(&root);
}

#[test]
fn tampered_register_journal_path_is_rejected_and_retained() {
    let root = root("tampered-journal");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    let journal_dir = root.join("Applications/.rongos-transactions");
    fs::create_dir_all(&journal_dir).unwrap();
    let journal = journal_dir.join(format!("register-{}.json", record.app_id));
    fs::write(
        &journal,
        serde_json::to_vec(&serde_json::json!({
            "record": &record,
            "staged_bundle": root.join("outside.app"),
            "target_bundle": &record.bundle_path,
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(
        matches!(lifecycle.list(), Err(rongos_app::AppError::InvalidField { field, .. }) if field == "staged_bundle")
    );
    assert!(journal.exists());
    cleanup(&root);
}

#[test]
fn install_is_transactional_when_app_is_unknown() {
    let root = root("unknown");
    let lifecycle = Lifecycle::new(&root);
    assert!(lifecycle.install("org.example.missing").is_err());
    assert!(!root.join("var").exists());
    cleanup(&root);
}

#[test]
fn cli_rejects_missing_arguments_without_creating_registry_state() {
    let root = root("cli-usage");
    let binary =
        std::env::var_os("CARGO_BIN_EXE_rongos-app").expect("cargo exposes the app binary");
    let output = std::process::Command::new(binary)
        .args(["--root", root.to_str().unwrap(), "install"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(!root.join("var/lib/rongos/apps/registry.json").exists());
    cleanup(&root);
}

#[test]
fn cli_is_enabled_is_false_until_manager_enable() {
    let root = root("cli-is-enabled");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let binary =
        std::env::var_os("CARGO_BIN_EXE_rongos-app").expect("cargo exposes the app binary");

    let disabled = std::process::Command::new(&binary)
        .args([
            "--root",
            root.to_str().unwrap(),
            "is-enabled",
            &record.app_id,
        ])
        .output()
        .unwrap();
    assert_eq!(disabled.status.code(), Some(1));

    lifecycle.enable(&record.app_id).unwrap();
    let enabled = std::process::Command::new(&binary)
        .args([
            "--root",
            root.to_str().unwrap(),
            "is-enabled",
            &record.app_id,
        ])
        .output()
        .unwrap();
    assert_eq!(enabled.status.code(), Some(0));
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn service_gate_rechecks_admin_approval_after_enable() {
    let (root, lifecycle, record, approvals) = approval_fixture();
    let allowed = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_rongos-app"))
            .arg("--root")
            .arg(&root)
            .args(["is-enabled", &record.app_id])
            .output()
            .unwrap()
            .status
            .success()
    };
    lifecycle.enable(&record.app_id).unwrap();
    assert!(allowed());
    fs::remove_file(approvals).unwrap();
    assert!(!allowed());
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn cli_list_info_and_doctor_have_deterministic_jsonl_events() {
    let root = root("cli-inspect");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let binary =
        std::env::var_os("CARGO_BIN_EXE_rongos-app").expect("cargo exposes the app binary");
    for command in ["list", "info", "doctor"] {
        let mut args = vec![
            "--jsonl".to_string(),
            "--root".to_string(),
            root.to_str().unwrap().to_string(),
            command.to_string(),
        ];
        if command != "list" {
            args.push(record.app_id.clone());
        }
        let output = std::process::Command::new(&binary)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{command}");
        let event = String::from_utf8(output.stdout).unwrap();
        assert!(event.contains(&format!("\"app_id\":\"{}\"", record.app_id)));
        assert!(event.contains("\"status\":\"ok\""));
        assert!(event.contains("\"enabled\":false"));
        assert!(event.contains("\"service_state\":"));
        assert!(event.contains("\"digest\":\"sha256:"));
        assert!(event.contains("\"signature_status\":\"unsigned\""));
        assert!(event.contains("\"verification\":"));
        assert!(event.contains("\"health\":"));
    }
    cleanup(&root);
}

#[test]
fn jsonl_errors_keep_the_registered_app_context() {
    let root = root("cli-jsonl");
    let bundle_path = bundle(&root, "1.0.0", None);
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle_path).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.enable(&record.app_id).unwrap();
    let binary =
        std::env::var_os("CARGO_BIN_EXE_rongos-app").expect("cargo exposes the app binary");
    let output = std::process::Command::new(binary)
        .args([
            "--jsonl",
            "--root",
            root.to_str().unwrap(),
            "launch",
            &record.app_id,
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let event = String::from_utf8(output.stdout).unwrap();
    assert!(event.contains(&format!("\"app_id\":\"{}\"", record.app_id)));
    assert!(event.contains("\"version\":\"1.0.0\""));
    assert!(event.contains("\"error_code\":\"supervisor_unavailable\""));
    cleanup(&root);
}

fn registration_fixture(root: &Path) -> (Lifecycle, rongos_app::AppRecord, PathBuf, PathBuf) {
    let lifecycle = Lifecycle::new(root);
    let record = lifecycle.register(&bundle(root, "1.0.0", None)).unwrap();
    let staged = record
        .bundle_path
        .with_file_name(format!(".{}.registering.app", record.app_id));
    let journal = root.join(format!(
        "Applications/.rongos-transactions/register-{}.json",
        record.app_id
    ));
    fs::write(
        &journal,
        serde_json::json!({"record": &record, "staged_bundle":&staged,
        "target_bundle":&record.bundle_path})
        .to_string(),
    )
    .unwrap();
    (lifecycle, record, staged, journal)
}

#[test]
fn registration_replay_restores_missing_target_even_with_persisted_record() {
    let root = root("recover-register-stage");
    let (lifecycle, record, staged, journal) = registration_fixture(&root);
    make_writable(&record.bundle_path);
    fs::rename(&record.bundle_path, &staged).unwrap();
    lifecycle.verify(&record.app_id).unwrap();
    assert!(record.bundle_path.is_dir());
    assert!(!staged.exists() && !journal.exists());
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn registration_replay_keeps_journal_for_missing_or_altered_target() {
    for missing in [false, true] {
        let root = root("invalid-register-target");
        let (lifecycle, record, _, journal) = registration_fixture(&root);
        make_writable(&record.bundle_path);
        if missing {
            fs::remove_dir_all(&record.bundle_path).unwrap();
        } else {
            fs::write(record.bundle_path.join("Contents/MacOS/app"), b"changed").unwrap();
        }
        assert!(lifecycle.list().is_err());
        assert!(journal.is_file());
        make_writable(&root);
        cleanup(&root);
    }
}

#[cfg(unix)]
#[test]
fn registration_publication_failure_cleans_only_its_stage() {
    use std::os::unix::fs::PermissionsExt;
    let root = root("journal-publish");
    let lifecycle = Lifecycle::new(&root);
    let source = bundle(&root, "1.0.0", None);
    let transactions = root.join("Applications/.rongos-transactions");
    fs::create_dir_all(&transactions).unwrap();
    fs::set_permissions(&transactions, fs::Permissions::from_mode(0o500)).unwrap();
    let result = lifecycle.register(&source);
    fs::set_permissions(&transactions, fs::Permissions::from_mode(0o700)).unwrap();
    if unsafe { libc::geteuid() } != 0 {
        assert!(result.is_err());
    }
    assert!(!root
        .join("Applications/.org.example.lifecycle.registering.app")
        .exists());
    assert!(source.is_dir());
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn interrupted_install_removes_only_new_directories_and_restores_existing_modes() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for phase in ["prepared", "config_switched"] {
        let root = root("install-created");
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
        fs::create_dir_all(&record.data_path).unwrap();
        fs::write(record.data_path.join("sentinel"), b"keep").unwrap();
        let data = fs::metadata(&record.data_path).unwrap();
        for dir in [
            &record.config_path,
            &record.cache_path,
            &record.runtime_path,
        ] {
            fs::create_dir_all(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let generated = record.config_path.join(".generated");
        let stage = record.config_path.join(".generated.staging");
        let units = if phase == "prepared" {
            &stage
        } else {
            &generated
        };
        fs::create_dir(units).unwrap();
        fs::write(units.join("worker.service"), b"new").unwrap();
        let journal = root.join(format!(
            "Applications/.rongos-transactions/install-{}.json",
            record.app_id
        ));
        fs::write(&journal,serde_json::json!({"record":&record, "phase":phase,
            "config_path":&generated, "config_backup":record.config_path.join(".generated.previous"),
            "config_had_previous":false, "created_paths":["config","cache","log","runtime"],
            "original_metadata":{"data":{"uid":data.uid(),"gid":data.gid(),"mode":0o750,"dev":data.dev(),"ino":data.ino()}}
        }).to_string()).unwrap();
        lifecycle.list().unwrap();
        assert!(!journal.exists());
        assert_eq!(
            fs::read(record.data_path.join("sentinel")).unwrap(),
            b"keep"
        );
        assert_eq!(
            fs::metadata(&record.data_path).unwrap().mode() & 0o7777,
            0o750
        );
        for dir in [
            &record.config_path,
            &record.cache_path,
            &record.log_path,
            &record.runtime_path,
        ] {
            assert!(!dir.exists(), "{dir:?}");
        }
        make_writable(&root);
        cleanup(&root);
    }
}

#[cfg(unix)]
#[test]
fn install_journals_survive_a_recreated_runtime_tree_on_either_side_of_commit() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    for committed in [false, true] {
        let root = root("install-reboot");
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
        if committed {
            lifecycle.install(&record.app_id).unwrap();
        } else {
            fs::create_dir_all(&record.runtime_path).unwrap();
        }
        let old = fs::metadata(&record.runtime_path).unwrap();
        fs::rename(root.join("run"), root.join("prior-run")).unwrap();
        fs::create_dir_all(&record.runtime_path).unwrap();
        fs::write(record.runtime_path.join("new-boot"), b"preserve").unwrap();
        let journal = root.join(format!(
            "Applications/.rongos-transactions/install-{}.json",
            record.app_id
        ));
        fs::write(&journal, serde_json::json!({
            "record": &record, "phase": if committed {"config_switched"} else {"prepared"},
            "config_path": record.config_path.join(".generated"),
            "config_backup": record.config_path.join(".generated.previous"),
            "config_had_previous":false, "created_paths":["runtime"],
            "created_metadata":{"runtime":{"mode":0o700,"uid":old.uid(),"gid":old.gid(),"ino":old.ino(),"dev":old.dev()}}
        }).to_string()).unwrap();
        lifecycle.list().unwrap();
        assert!(!journal.exists());
        assert_eq!(
            fs::read(record.runtime_path.join("new-boot")).unwrap(),
            b"preserve"
        );
        if committed {
            assert_eq!(
                fs::metadata(&record.runtime_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            lifecycle.doctor(&record.app_id).unwrap();
        }
        make_writable(&root);
        cleanup(&root);
    }
}

#[cfg(unix)]
#[test]
fn interrupted_install_never_erases_new_user_files_or_replacement_directories() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("created-identity");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let data = &record.data_path;
    fs::create_dir_all(data).unwrap();
    let metadata = fs::metadata(data).unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::write(&journal,serde_json::json!({"record":&record,"phase":"prepared",
        "config_path":record.config_path.join(".generated"),"config_backup":record.config_path.join(".generated.previous"),
        "config_had_previous":false,"created_paths":["data"],
        "created_metadata":{"data":{"mode":0o700,"uid":metadata.uid(),"gid":metadata.gid(),"ino":metadata.ino(),"dev":metadata.dev()}}
    }).to_string()).unwrap();
    let original = root.join("original-data");
    fs::rename(data, &original).unwrap();
    fs::create_dir(data).unwrap();
    fs::set_permissions(data, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(lifecycle.list().is_err());
    assert!(journal.is_file() && data.is_dir());
    assert_eq!(fs::metadata(data).unwrap().mode() & 0o7777, 0o750);
    fs::remove_dir(data).unwrap();
    fs::rename(&original, data).unwrap();
    fs::write(data.join("user-data"), b"preserve").unwrap();
    assert!(lifecycle.list().is_err());
    assert_eq!(fs::read(data.join("user-data")).unwrap(), b"preserve");
    assert!(journal.exists());
    fs::remove_file(data.join("user-data")).unwrap();
    lifecycle.list().unwrap();
    assert!(!journal.exists() && !data.exists());
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn manifest_cannot_self_approve_arbitrary_automatic_capabilities() {
    for name in ["network.external", "deployment.apply", "unknown.read"] {
        let root = root("automatic-denied");
        let source = bundle(&root, "1.0.0", None);
        add_manifest_fields(&source,&format!("<key>RongOSCapabilities</key><array><dict><key>name</key><string>{name}</string><key>authorization</key><string>automatic</string></dict></array>"));
        let lifecycle = Lifecycle::new(&root);
        let record = lifecycle.register(&source).unwrap();
        lifecycle.install(&record.app_id).unwrap();
        assert!(matches!(
            lifecycle.enable(&record.app_id),
            Err(rongos_app::AppError::CapabilityApprovalRequired { .. })
        ));
        assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
        make_writable(&root);
        cleanup(&root);
    }
}

#[test]
fn registration_retry_quarantines_orphan_without_using_its_contents() {
    let root = root("orphan-registration");
    let source = bundle(&root, "1.0.0", None);
    let orphan = root.join("Applications/.org.example.lifecycle.registering.app");
    fs::create_dir_all(&orphan).unwrap();
    fs::write(orphan.join("partial"), b"incomplete").unwrap();
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&source).unwrap();
    assert!(!orphan.exists());
    assert!(!record.bundle_path.join("partial").exists());
    lifecycle.verify(&record.app_id).unwrap();
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn startup_quarantines_orphan_incoming_before_rollback() {
    let root = root("orphan-upgrade");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let versions = root
        .join("Applications/.rongos-versions")
        .join(&record.app_id);
    let orphan = versions.join(".incoming-123-42.app");
    fs::create_dir_all(&orphan).unwrap();
    fs::write(orphan.join("partial"), b"incomplete").unwrap();
    let diagnostic = versions.join(".incoming-123-41.failed");
    fs::create_dir(versions.join(".incoming-123-41.app")).unwrap();
    fs::write(&diagnostic, b"retain").unwrap();
    lifecycle.list().unwrap();
    assert!(!orphan.exists() || orphan.with_extension("failed").is_file());
    assert_eq!(fs::read(diagnostic).unwrap(), b"retain");
    assert!(matches!(
        lifecycle.rollback(&record.app_id),
        Err(rongos_app::AppError::NoRollbackVersion { .. })
    ));
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn concurrent_registration_is_serialized_across_apps_and_rejects_duplicates() {
    let root = root("concurrent");
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut threads = Vec::new();
    for index in 0..8 {
        let root = root.clone();
        let path = bundle(&root, &format!("1.0.{index}"), None);
        let info = path.join("Contents/Info.plist");
        let id = format!("org.example.app{}", index % 4);
        fs::write(
            &info,
            fs::read_to_string(&info)
                .unwrap()
                .replace("org.example.lifecycle", &id),
        )
        .unwrap();
        let barrier = barrier.clone();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            Lifecycle::new(root).register(&path)
        }));
    }
    let results: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 4);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(rongos_app::AppError::Duplicate { .. })))
            .count(),
        4
    );
    let lifecycle = Lifecycle::new(&root);
    let records = lifecycle.list().unwrap();
    assert_eq!(records.len(), 4);
    for record in records {
        lifecycle.verify(&record.app_id).unwrap();
    }
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn cli_recovery_waits_for_the_app_lock_before_quarantining_an_incoming_copy() {
    use std::time::{Duration, Instant};
    let root = root("recovery-concurrency");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let applications = root.join("Applications");
    let locks = applications.join(".rongos-locks");
    let app = fs::File::open(locks.join(format!("app-{}.lock", record.app_id))).unwrap();
    let registry = fs::File::open(locks.join("registry.lock")).unwrap();
    let orphan = applications
        .join(".rongos-versions")
        .join(&record.app_id)
        .join(".incoming-12-0.app");
    fs::create_dir_all(&orphan).unwrap();
    app.lock().unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_rongos-app"))
        .arg("--root")
        .arg(&root)
        .arg("list")
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match registry.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => break,
            Err(error) => panic!("{error}"),
            Ok(()) => registry.unlock().unwrap(),
        }
        assert!(child.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline, "child did not reach recovery");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!orphan.with_extension("failed").exists());
    app.unlock().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(orphan.with_extension("failed").is_file());
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn enable_defers_contextual_requests_without_persisting_runtime_authority() {
    use rongos_app::capability::ApprovalContext;
    let root = root("operation-approval");
    let source = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &source,
        r#"<key>RongOSCapabilities</key><array>
        <dict><key>name</key><string>artifact.publish</string><key>authorization</key><string>user_confirmation</string></dict>
        <dict><key>name</key><string>agent.observe</string><key>authorization</key><string>sandbox_only</string></dict>
    </array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&source).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    lifecycle.enable(&record.app_id).unwrap();
    let reopened = Lifecycle::new(&root);
    assert!(reopened.record(&record.app_id).unwrap().enabled);
    let authorize =
        |name: &str, context| reopened.authorize_operation(&record.app_id, name, context);
    for (name, allowed, wrong) in [
        (
            "artifact.publish",
            ApprovalContext::user_confirmed(),
            ApprovalContext::sandboxed(),
        ),
        (
            "agent.observe",
            ApprovalContext::sandboxed(),
            ApprovalContext::user_confirmed(),
        ),
    ] {
        assert!(authorize(name, ApprovalContext::default()).is_err());
        assert!(authorize(name, wrong).is_err());
        authorize(name, allowed).unwrap();
        assert!(authorize(name, ApprovalContext::default()).is_err());
    }
    reopened.disable(&record.app_id).unwrap();
    assert!(matches!(
        authorize("artifact.publish", ApprovalContext::user_confirmed()),
        Err(rongos_app::AppError::NotEnabled { .. })
    ));
    assert!(!root.join("etc/rongos/app-approvals").exists());
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn verification_rejects_undeclared_special_files_even_after_open() {
    use std::os::unix::{ffi::OsStrExt, net::UnixListener};
    let root = root("special");
    let source = bundle(&root, "1.0.0", Some("bundle_integrity"));
    let opened = rongos_app::Bundle::open(&source).unwrap();
    let app = Lifecycle::new(&root);
    let special = source.join("Contents/extra");
    let fifo = std::ffi::CString::new(special.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(opened.verify(std::env::consts::ARCH).is_err());
    assert!(app.verify_path(&source).is_err());
    fs::remove_file(&special).unwrap();
    // A shorter socket path fits the platform's sockaddr_un limit.
    let socket = root.join("sock");
    let listener = UnixListener::bind(&socket).unwrap();
    fs::rename(socket, &special).unwrap();
    assert!(opened.verify(std::env::consts::ARCH).is_err());
    assert!(app.verify_path(&source).is_err());
    drop(listener);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn manager_controls_private_service_env_and_preserves_its_contents() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("manager-env");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let env = record.config_path.join("service.env");
    let metadata = fs::symlink_metadata(&env).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(
        fs::metadata(&record.config_path).unwrap().uid(),
        metadata.uid()
    );
    fs::write(&env, b"ADMIN_SETTING=keep").unwrap();
    lifecycle.install(&record.app_id).unwrap();
    assert_eq!(fs::read(&env).unwrap(), b"ADMIN_SETTING=keep");
    fs::set_permissions(&env, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(lifecycle.enable(&record.app_id).is_err());
    assert!(lifecycle.doctor(&record.app_id).is_err());
    assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn service_env_symlinks_are_rejected_before_install_and_activation() {
    use std::os::unix::fs::symlink;
    let root = root("env-link");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    fs::create_dir_all(&record.config_path).unwrap();
    let target = root.join("outside");
    fs::write(&target, b"untouched").unwrap();
    let env = record.config_path.join("service.env");
    symlink(&target, &env).unwrap();
    assert!(lifecycle.install(&record.app_id).is_err());
    assert!(env.is_symlink());
    fs::remove_file(&env).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    fs::remove_file(&env).unwrap();
    symlink(&target, &env).unwrap();
    assert!(lifecycle.enable(&record.app_id).is_err());
    assert!(lifecycle.doctor(&record.app_id).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"untouched");
    fs::remove_file(&env).unwrap();
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn committed_install_rechecks_private_modes_and_keeps_journal_on_unsafe_env() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let root = root("committed-owner");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    let backup = record.config_path.join(".generated.previous");
    fs::create_dir(&backup).unwrap();
    fs::write(&journal,serde_json::json!({"record":&record,"phase":"config_switched",
        "config_path":record.config_path.join(".generated"),"config_backup":&backup,"config_had_previous":true
    }).to_string()).unwrap();
    let env = record.config_path.join("service.env");
    if env.exists() {
        fs::remove_file(&env).unwrap();
    }
    symlink(root.join("missing"), &env).unwrap();
    fs::set_permissions(&record.data_path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(lifecycle.list().is_err());
    assert!(journal.exists() && backup.exists());
    fs::remove_file(&env).unwrap();
    fs::write(&env, b"ADMIN_SETTING=keep").unwrap();
    fs::set_permissions(&env, fs::Permissions::from_mode(0o600)).unwrap();
    lifecycle.list().unwrap();
    for path in [
        &record.data_path,
        &record.config_path,
        &record.cache_path,
        &record.log_path,
        &record.runtime_path,
    ] {
        let metadata = fs::metadata(path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    }
    assert!(!journal.exists() && !backup.exists());
    assert_eq!(fs::read(env).unwrap(), b"ADMIN_SETTING=keep");
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn doctor_reports_directory_mode_drift_without_repairing_it() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = root("doctor-modes");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle
        .register(&bundle(&root, "1.0.0", Some("bundle_integrity")))
        .unwrap();
    lifecycle.install(&record.app_id).unwrap();
    for dir in [
        &record.data_path,
        &record.config_path,
        &record.cache_path,
        &record.log_path,
        &record.runtime_path,
    ] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            lifecycle.doctor(&record.app_id).is_err(),
            "{}",
            dir.display()
        );
        assert_eq!(fs::metadata(dir).unwrap().mode() & 0o7777, 0o750);
        assert!(!record.log_path.join("health-1.0.0.log").exists());
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    lifecycle.doctor(&record.app_id).unwrap();
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn failed_install_only_removes_new_empty_shared_ancestors() {
    let root = root("creation-ancestors");
    let lifecycle = Lifecycle::new(&root);
    let input = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &input,
        r#"<key>RongOSServices</key><array><dict><key>Name</key><string>worker</string><key>User</key><string>unprovisioned-rongos-fixture</string></dict></array>"#,
    );
    let record = lifecycle.register(&input).unwrap();
    fs::create_dir_all(root.join("var/cache")).unwrap();
    assert!(lifecycle.install(&record.app_id).is_err());
    assert!(root.join("var/cache").is_dir());
    assert!(lifecycle.registry_path().is_file());
    for dir in ["etc", "run", "var/cache/rongos", "var/log"] {
        assert!(!root.join(dir).exists(), "{dir}");
    }
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn replay_prunes_partially_created_empty_ancestors_but_keeps_shared_ones() {
    let root = root("ancestor-crash");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let journal = root.join(format!(
        "Applications/.rongos-transactions/install-{}.json",
        record.app_id
    ));
    fs::create_dir_all(root.join("etc/rongos/apps")).unwrap();
    fs::create_dir_all(root.join("var/log/rongos/apps")).unwrap();
    fs::write(root.join("etc/rongos/keep"), b"shared").unwrap();
    fs::write(&journal,serde_json::json!({
        "record":&record,"phase":"prepared","config_path":record.config_path.join(".generated"),
        "config_backup":record.config_path.join(".generated.previous"),"config_had_previous":false,
        "created_paths":["parent:etc","parent:etc/rongos","parent:etc/rongos/apps","parent:var/log","parent:var/log/rongos","parent:var/log/rongos/apps","config","log"]
    }).to_string()).unwrap();
    assert_eq!(lifecycle.record(&record.app_id).unwrap(), record);
    assert!(!root.join("var/log").exists());
    assert!(!root.join("etc/rongos/apps").exists());
    assert_eq!(fs::read(root.join("etc/rongos/keep")).unwrap(), b"shared");
    assert!(!journal.exists());
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn install_stops_before_registry_commit_on_intermediate_directory_sync_failure() {
    use std::os::unix::fs::PermissionsExt;
    let root = root("ancestor-sync");
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&bundle(&root, "1.0.0", None)).unwrap();
    let parent = root.join("var/cache");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o300)).unwrap();
    let can_open = fs::File::open(&parent).is_ok();
    let result = lifecycle.install(&record.app_id);
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    if can_open {
        result.unwrap();
    } else {
        assert!(matches!(result, Err(rongos_app::AppError::Io {path, ..}) if path == parent));
        let registry = rongos_app::AppRegistry::load(&lifecycle.registry_path()).unwrap();
        assert_eq!(registry.apps[&record.app_id], record);
        let journal = root.join(format!(
            "Applications/.rongos-transactions/install-{}.json",
            record.app_id
        ));
        let saved: serde_json::Value =
            serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
        assert!(saved["created_metadata"]["parent:var/cache/rongos"].is_object());
        lifecycle.list().unwrap();
        assert!(!journal.exists());
        assert!(!parent.join("rongos").exists());
        assert!(parent.is_dir());
    }
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
fn approval_fixture() -> (PathBuf, Lifecycle, rongos_app::AppRecord, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let root = root("approval-trust");
    let source = bundle(&root, "1.0.0", None);
    add_manifest_fields(
        &source,
        r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.external</string><key>authorization</key><string>admin_approval</string></dict></array>"#,
    );
    let lifecycle = Lifecycle::new(&root);
    let record = lifecycle.register(&source).unwrap();
    lifecycle.install(&record.app_id).unwrap();
    let dir = root.join("etc/rongos/app-approvals");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.join(format!("{}.json", record.app_id));
    fs::write(&path, br#"["network.external"]"#).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    (root, lifecycle, record, path)
}

#[cfg(unix)]
#[test]
fn only_private_single_link_approval_files_can_enable_an_app() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (root, lifecycle, record, path) = approval_fixture();
    let before = fs::read(lifecycle.registry_path()).unwrap();
    for mode in [0o644, 0o660, 0o666, 0o700, 0o400] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        assert!(lifecycle.enable(&record.app_id).is_err(), "mode {mode:o}");
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = root.join("other.json");
    fs::hard_link(&path, &alias).unwrap();
    assert!(lifecycle.enable(&record.app_id).is_err());
    fs::remove_file(&path).unwrap();
    symlink(&alias, &path).unwrap();
    assert!(lifecycle.enable(&record.app_id).is_err());
    fs::remove_file(&path).unwrap();
    fs::rename(alias, &path).unwrap();
    assert_eq!(fs::read(lifecycle.registry_path()).unwrap(), before);
    lifecycle.enable(&record.app_id).unwrap();
    assert!(lifecycle.record(&record.app_id).unwrap().enabled);
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn approval_ancestors_must_be_real_and_not_group_or_world_writable() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let (root, lifecycle, record, path) = approval_fixture();
    let approvals = path.parent().unwrap();
    for dir in [
        &root,
        &root.join("etc"),
        &root.join("etc/rongos"),
        approvals,
    ] {
        let original = fs::metadata(dir).unwrap().permissions();
        for mode in [0o770, 0o707] {
            fs::set_permissions(dir, fs::Permissions::from_mode(mode)).unwrap();
            let result = lifecycle.enable(&record.app_id);
            fs::set_permissions(dir, original.clone()).unwrap();
            assert!(result.is_err(), "{dir:?} mode {mode:o}");
        }
    }
    let elsewhere = root.join("elsewhere");
    fs::rename(approvals, &elsewhere).unwrap();
    symlink(&elsewhere, approvals).unwrap();
    assert!(lifecycle.enable(&record.app_id).is_err());
    assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
    fs::remove_file(approvals).unwrap();
    fs::rename(elsewhere, approvals).unwrap();
    lifecycle.enable(&record.app_id).unwrap();
    make_writable(&root);
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn removal_uses_sibling_staging_and_disposes_runtime_after_commit() {
    let root = root("local-removal");
    let app = Lifecycle::new(&root);
    let record = app.register(&bundle(&root, "1.0.0", None)).unwrap();
    app.install(&record.app_id).unwrap();
    let tx = root.join(format!("Applications/.{}.removing", record.app_id));
    fs::create_dir(&tx).unwrap();
    let journal = tx.join("record.json");
    let staged = record
        .config_path
        .with_file_name(format!(".{}.removing", record.app_id));
    fs::rename(&record.config_path, &staged).unwrap();
    fs::write(
        journal,
        serde_json::json!({"record":&record,"phase":"pre_commit","local_staging":true}).to_string(),
    )
    .unwrap();
    app.list().unwrap();
    assert!(record.config_path.join("service.env").is_file());
    assert!(!staged.exists());
    let data = record.data_path.join("state");
    fs::write(&data, b"preserve").unwrap();
    std::os::unix::fs::symlink(&data, record.runtime_path.join("pointer")).unwrap();
    app.remove(&record.app_id).unwrap();
    assert!(!record.runtime_path.exists());
    assert_eq!(fs::read(data).unwrap(), b"preserve");
    cleanup(&root);
}

#[cfg(unix)]
#[test]
fn reboot_provisions_missing_runtime_for_activation_doctor_and_versions() {
    use std::os::unix::fs::{symlink, MetadataExt};
    let root = root("reboot-runtime");
    let app = Lifecycle::new(&root);
    let record = app.register(&bundle(&root, "1.0.0", None)).unwrap();
    let id = &record.app_id;
    app.install(id).unwrap();
    for command in ["doctor", "enable", "upgrade", "rollback", "check"] {
        fs::remove_dir_all(root.join("run")).unwrap();
        match command {
            "doctor" => app.doctor(id).unwrap(),
            "enable" => app.enable(id).unwrap(),
            "upgrade" => {
                app.upgrade(&bundle(&root, "2.0.0", None)).unwrap();
            }
            "rollback" => {
                app.rollback(id).unwrap();
            }
            _ => {
                app.check_enabled(id).unwrap();
            }
        }
        let metadata = fs::metadata(&record.runtime_path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o700);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    }
    fs::remove_dir_all(root.join("run")).unwrap();
    symlink(root.join("var"), root.join("run")).unwrap();
    assert!(app.doctor(id).is_err());
    fs::remove_file(root.join("run")).unwrap();
    make_writable(&root);
    cleanup(&root);
}

#[test]
fn service_arguments_are_never_help_or_global_options() {
    let root = root("service-arguments");
    let binary = env!("CARGO_BIN_EXE_rongos-app");
    for name in [
        "--help", "-h", "--root", "--jsonl", "worker", "worker-2", "_api", "worker.1",
    ] {
        let out = std::process::Command::new(binary)
            .arg("--root")
            .arg(&root)
            .args([
                "check-service",
                "org.example.missing",
                name,
                "digest",
                "hash",
            ])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        if !name.starts_with('-') {
            assert_eq!(out.status.code(), Some(1));
        }
    }
    cleanup(&root);
}
