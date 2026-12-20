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
    AppRecord {
        app_id: app_id.to_string(),
        bundle_path: PathBuf::from(format!("/Applications/{app_id}.app")),
        version: "1.0.0".to_string(),
        architecture: "aarch64".to_string(),
        enabled: false,
        service_state: "unregistered".to_string(),
        digest: "sha256:abc123".to_string(),
        signature_status: "unsigned".to_string(),
        installed_at: 1_700_000_000,
        updated_at: 1_700_000_000,
        data_path: PathBuf::from(format!("/var/lib/rongos/apps/{app_id}")),
        config_path: PathBuf::from(format!("/etc/rongos/apps/{app_id}")),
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

    let mut registry = AppRegistry::load(&path).unwrap();
    registry.register(record("org.rongos.factory")).unwrap();
    registry.save_atomic(&path).unwrap();

    let loaded = AppRegistry::load(&path).unwrap();
    assert_eq!(loaded.apps.len(), 1);
    assert_eq!(
        loaded.apps["org.rongos.factory"],
        record("org.rongos.factory")
    );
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
        br#"{"apps":{"../escape":{"app_id":"../escape","bundle_path":"/Applications/escape.app","version":"1.0.0","architecture":"aarch64","enabled":false,"service_state":"unregistered","digest":"sha256:abc123","signature_status":"unsigned","installed_at":1700000000,"updated_at":1700000000,"data_path":"/var/lib/rongos/apps/../escape","config_path":"/etc/rongos/apps/../escape"}}}"#,
    )
    .unwrap();

    assert!(AppRegistry::load(&path).is_err());
    remove(&root);
}

#[test]
fn enabled_state_and_current_version_persist() {
    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::default();
    registry.register(record("org.rongos.factory")).unwrap();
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
    let mut registry = AppRegistry::default();
    registry.register(record("org.rongos.factory")).unwrap();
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

    let root = test_root();
    fs::create_dir_all(&root).unwrap();
    let path = root.join("registry.json");
    let mut registry = AppRegistry::default();
    registry.register(record("org.rongos.factory")).unwrap();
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
