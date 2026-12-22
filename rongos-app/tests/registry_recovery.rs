use rongos_app::registry::{AppRecord, AppRegistry};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn test_root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "rongos-app-registry-{nonce}-{}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn record(app_id: &str) -> AppRecord {
    record_under(Path::new("/"), app_id)
}

fn record_under(root: &Path, app_id: &str) -> AppRecord {
    AppRecord {
        app_id: app_id.to_string(),
        bundle_path: root.join(format!("Applications/{app_id}.app")),
        version: "1.0.0".to_string(),
        architecture: "aarch64".to_string(),
        enabled: false,
        service_state: "unregistered".to_string(),
        digest: "sha256:abc123".to_string(),
        signature_status: "unsigned".to_string(),
        installed_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        data_path: root.join(format!("var/lib/rongos/apps/{app_id}")),
        config_path: root.join(format!("etc/rongos/apps/{app_id}")),
        cache_path: root.join(format!("var/cache/rongos/apps/{app_id}")),
        log_path: root.join(format!("var/log/rongos/apps/{app_id}")),
        runtime_path: root.join(format!("run/rongos/apps/{app_id}")),
    }
}

fn remove(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

#[test]
fn registration_round_trips_through_atomic_json() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");

    let expected = record_under(&root, "org.rongos.factory");
    let mut registry = AppRegistry::load(&path).unwrap();
    registry.register(expected.clone()).unwrap();
    registry.save_atomic(&path).unwrap();

    let loaded = AppRegistry::load(&path).unwrap();
    assert_eq!(loaded.apps.len(), 1);
    assert_eq!(loaded.apps["org.rongos.factory"], expected);
    remove(&root);
}

#[test]
fn duplicate_app_ids_are_rejected_without_replacing_the_record() {
    let mut registry = AppRegistry::default();
    registry.register(record("org.rongos.factory")).unwrap();
    let error = registry.register(record("org.rongos.factory")).unwrap_err();

    assert!(error.to_string().contains("duplicate"));
    assert_eq!(registry.apps.len(), 1);
    assert_eq!(registry.apps["org.rongos.factory"].version, "1.0.0");
}

#[test]
fn unsafe_app_ids_are_rejected_by_registry_registration() {
    let mut registry = AppRegistry::default();
    for app_id in ["../escape", "nested/app", "/absolute", ".."] {
        assert!(
            registry.register(record(app_id)).is_err(),
            "accepted {app_id:?}"
        );
    }
    assert!(registry.apps.is_empty());
}

#[test]
fn registry_rejects_unsafe_versions_on_register_and_set_current_version() {
    let mut registry = AppRegistry::default();
    let mut value = record("org.rongos.factory");
    value.version = "../escape".to_string();
    assert!(registry.register(value).is_err());
    registry.register(record("org.rongos.factory")).unwrap();
    assert!(registry
        .set_current_version("org.rongos.factory", "a/b")
        .is_err());
}

#[test]
fn registration_rejects_each_record_path_outside_the_derived_layout() {
    let mut invalid_bundle = record("org.rongos.factory");
    invalid_bundle.bundle_path = PathBuf::from("/outside/org.rongos.factory.app");
    assert!(AppRegistry::default().register(invalid_bundle).is_err());

    let mut invalid_data = record("org.rongos.factory");
    invalid_data.data_path = PathBuf::from("/outside/data");
    assert!(AppRegistry::default().register(invalid_data).is_err());

    let mut invalid_config = record("org.rongos.factory");
    invalid_config.config_path = PathBuf::from("/outside/config");
    assert!(AppRegistry::default().register(invalid_config).is_err());

    let mut invalid_cache = record("org.rongos.factory");
    invalid_cache.cache_path = PathBuf::from("/outside/cache");
    assert!(AppRegistry::default().register(invalid_cache).is_err());

    let mut invalid_log = record("org.rongos.factory");
    invalid_log.log_path = PathBuf::from("/outside/log");
    assert!(AppRegistry::default().register(invalid_log).is_err());

    let mut invalid_runtime = record("org.rongos.factory");
    invalid_runtime.runtime_path = PathBuf::from("/outside/runtime");
    assert!(AppRegistry::default().register(invalid_runtime).is_err());
}

#[test]
fn registration_uses_the_registry_root_when_loaded_from_a_path() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::load(&path).unwrap();

    assert!(registry.register(record("org.rongos.factory")).is_err());
    assert!(registry
        .register(record_under(&root, "org.rongos.factory"))
        .is_ok());
    remove(&root);
}

#[test]
fn malformed_or_truncated_existing_registry_is_not_replaced_with_empty_state() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    fs::write(&path, br#"{"#).unwrap();

    let error = AppRegistry::load(&path).unwrap_err();

    assert!(error.to_string().contains("registry"));
    assert_eq!(fs::read(&path).unwrap(), b"{");
    remove(&root);
}

#[test]
fn save_rejects_record_paths_outside_the_registry_root() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut invalid = record_under(&root, "org.rongos.factory");
    invalid.runtime_path = root.join("outside/runtime");
    let mut registry = AppRegistry::default();
    registry.apps.insert(invalid.app_id.clone(), invalid);

    assert!(registry.save_atomic(&path).is_err());
    assert!(!path.exists());
    remove(&root);
}

#[test]
fn save_refuses_to_replace_a_malformed_existing_registry() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    fs::write(&path, br#"{ truncated"#).unwrap();
    let old_bytes = fs::read(&path).unwrap();

    let mut registry = AppRegistry::default();
    registry.register(record("org.rongos.factory")).unwrap();

    assert!(registry.save_atomic(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), old_bytes);
    remove(&root);
}

#[test]
fn loading_rejects_registry_entries_with_unsafe_app_ids() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    fs::write(
        &path,
        br#"{"apps":{"../escape":{"app_id":"../escape","bundle_path":"/Applications/escape.app","version":"1.0.0","architecture":"aarch64","enabled":false,"service_state":"unregistered","digest":"sha256:abc123","signature_status":"unsigned","installed_at":1700000000,"updated_at":1700000000,"data_path":"/var/lib/rongos/apps/../escape","config_path":"/etc/rongos/apps/../escape","cache_path":"/var/cache/rongos/apps/../escape","log_path":"/var/log/rongos/apps/../escape","runtime_path":"/run/rongos/apps/../escape"}}}"#,
    )
    .unwrap();

    assert!(AppRegistry::load(&path).is_err());
    remove(&root);
}

#[test]
fn loading_rejects_record_paths_outside_the_derived_layout() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    fs::write(
        &path,
        br#"{"apps":{"org.rongos.factory":{"app_id":"org.rongos.factory","bundle_path":"/outside/org.rongos.factory.app","version":"1.0.0","architecture":"aarch64","enabled":false,"service_state":"unregistered","digest":"sha256:abc123","signature_status":"unsigned","installed_at":1700000000,"updated_at":1700000000,"data_path":"/var/lib/rongos/apps/org.rongos.factory","config_path":"/etc/rongos/apps/org.rongos.factory","cache_path":"/var/cache/rongos/apps/org.rongos.factory","log_path":"/var/log/rongos/apps/org.rongos.factory","runtime_path":"/run/rongos/apps/org.rongos.factory"}}}"#,
    )
    .unwrap();

    assert!(AppRegistry::load(&path).is_err());
    remove(&root);
}

#[test]
fn loads_prior_registry_shape_and_derives_missing_mutable_paths() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let prior_registry = format!(
        r#"{{"apps":{{"org.rongos.factory":{{"app_id":"org.rongos.factory","bundle_path":"{}/Applications/org.rongos.factory.app","version":"1.0.0","architecture":"aarch64","enabled":false,"service_state":"unregistered","digest":"sha256:abc123","signature_status":"unsigned","installed_at":1700000000,"updated_at":1700000000,"data_path":"{}/var/lib/rongos/apps/org.rongos.factory","config_path":"{}/etc/rongos/apps/org.rongos.factory"}}}}}}"#,
        root.display(),
        root.display(),
        root.display()
    );
    fs::write(&path, prior_registry).unwrap();

    let registry = AppRegistry::load(&path).unwrap();
    let app = &registry.apps["org.rongos.factory"];
    assert_eq!(
        app.cache_path,
        root.join("var/cache/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        app.log_path,
        root.join("var/log/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        app.runtime_path,
        root.join("run/rongos/apps/org.rongos.factory")
    );
    remove(&root);
}

#[test]
fn enabled_state_and_current_version_persist() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::load(&path).unwrap();
    registry
        .register(record_under(&root, "org.rongos.factory"))
        .unwrap();
    registry.set_enabled("org.rongos.factory", true).unwrap();
    registry
        .set_current_version("org.rongos.factory", "1.1.0")
        .unwrap();
    registry.save_atomic(&path).unwrap();

    let loaded = AppRegistry::load(&path).unwrap();
    let app = &loaded.apps["org.rongos.factory"];
    assert!(app.enabled);
    assert_eq!(app.version, "1.1.0");
    remove(&root);
}

#[test]
fn failed_atomic_write_leaves_existing_registry_bytes_unchanged() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::load(&path).unwrap();
    registry
        .register(record_under(&root, "org.rongos.factory"))
        .unwrap();
    registry.save_atomic(&path).unwrap();
    let old_bytes = fs::read(&path).unwrap();

    let blocker = root.join("not-a-directory");
    fs::write(&blocker, b"blocker").unwrap();
    assert!(registry
        .save_atomic(&blocker.join("registry.json"))
        .is_err());

    assert_eq!(fs::read(&path).unwrap(), old_bytes);
    remove(&root);
}

#[cfg(unix)]
#[test]
fn failed_replacement_keeps_the_old_registry_bytes() {
    use std::os::unix::fs::PermissionsExt;

    // Root can create a replacement even in a 0500 directory. Drop privileges
    // in a child only, so the rest of this test binary can keep running.
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::process::CommandExt;
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "failed_replacement_keeps_the_old_registry_bytes"])
            .env("TMPDIR", "/tmp")
            .gid(65534)
            .uid(65534)
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::load(&path).unwrap();
    registry
        .register(record_under(&root, "org.rongos.factory"))
        .unwrap();
    registry.save_atomic(&path).unwrap();
    let old_bytes = fs::read(&path).unwrap();

    fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
    let result = registry.save_atomic(&path);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), old_bytes);
    remove(&root);
}

#[cfg(unix)]
#[test]
fn atomic_registry_file_is_private() {
    use std::os::unix::fs::MetadataExt;

    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    AppRegistry::default().save_atomic(&path).unwrap();

    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    remove(&root);
}

#[cfg(unix)]
#[test]
fn registry_reports_directory_sync_failure_after_publishing_new_contents() {
    use std::os::unix::fs::PermissionsExt;
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::load(&path).unwrap();
    registry
        .register(record_under(&root, "org.example.sync"))
        .unwrap();
    // Search/write permissions allow rename but opening the parent for sync
    // requires read permission. Privileged runners can still open the directory.
    fs::set_permissions(&root, fs::Permissions::from_mode(0o300)).unwrap();
    let can_open = fs::File::open(&root).is_ok();
    let result = registry.save_atomic(&path);
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(AppRegistry::load(&path).unwrap(), registry);
    if can_open {
        result.unwrap();
    } else {
        assert!(result.is_err());
    }
    remove(&root);
}

#[cfg(unix)]
#[test]
fn registry_rejects_live_and_dangling_leaf_symlinks_before_load_or_save() {
    use std::os::unix::fs::symlink;
    let root = test_root();
    let path = root.join("var/lib/rongos/apps/registry.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let outside = root.join("outside.json");
    for present in [false, true] {
        if present {
            fs::write(&outside, br#"{"apps":{}}"#).unwrap();
        }
        symlink(&outside, &path).unwrap();
        assert!(AppRegistry::load(&path).is_err());
        assert!(AppRegistry::default().save_atomic(&path).is_err());
        assert_eq!(fs::read_link(&path).unwrap(), outside);
        assert_eq!(outside.exists(), present);
        if present {
            assert_eq!(fs::read(&outside).unwrap(), br#"{"apps":{}}"#);
        }
        fs::remove_file(&path).unwrap();
    }
    remove(&root);
}

#[cfg(unix)]
#[test]
fn registry_refuses_hardlinked_and_non_regular_leaves_without_replacement() {
    use std::os::unix::fs::MetadataExt;
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let alias = root.join("alias");
    fs::write(&alias, br#"{"apps":{}}"#).unwrap();
    fs::hard_link(&alias, &path).unwrap();
    assert!(AppRegistry::load(&path).is_err());
    assert!(AppRegistry::default().save_atomic(&path).is_err());
    assert_eq!(fs::metadata(&alias).unwrap().nlink(), 2);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(AppRegistry::load(&path).is_err());
    assert!(AppRegistry::default().save_atomic(&path).is_err());
    assert!(path.is_dir());
    remove(&root);
}

#[cfg(unix)]
#[test]
fn registry_fifo_is_rejected_without_reading_or_replacing_it() {
    use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};
    let root = test_root();
    fs::create_dir(&root).unwrap();
    let path = root.join("registry.json");
    let fifo = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    assert!(
        matches!(AppRegistry::load(&path),Err(rongos_app::AppError::InvalidField {field,..}) if field == "registry_path")
    );
    assert!(AppRegistry::default().save_atomic(&path).is_err());
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
    remove(&root);
}
