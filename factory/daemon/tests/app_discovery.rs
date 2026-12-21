use factoryd::apps::AppDiscovery;
use rongos_app::{AppPaths, AppRecord, AppRegistry, Bundle};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn temp_root() -> PathBuf {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        ^ u128::from(NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed));
    let path = std::env::temp_dir().join(format!("rongos-factory-app-discovery-{id}"));
    fs::create_dir_all(&path).unwrap();
    path
}

fn write_bundle(root: &Path, id: &str, version: &str) -> (PathBuf, String) {
    let bundle = root.join("Applications").join(format!("{id}.app"));
    let contents = bundle.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::write(contents.join("MacOS/main"), b"#!/bin/sh\n").unwrap();
    let mut permissions = fs::metadata(contents.join("MacOS/main")).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o755);
    }
    fs::set_permissions(contents.join("MacOS/main"), permissions).unwrap();
    let arch = std::env::consts::ARCH;
    fs::write(
        contents.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{id}</string>
<key>CFBundleName</key><string>Example</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>{arch}</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/main</string>
<key>RongOSCapabilities</key><array/>
</dict></plist>"#
        ),
    )
    .unwrap();
    let opened = Bundle::open(&bundle).unwrap();
    let digest = opened.content_digest().unwrap();
    (bundle, digest)
}

fn record(root: &Path, id: &str, bundle: PathBuf, version: &str, digest: String, enabled: bool) -> AppRecord {
    let paths = AppPaths::for_id(root, id).unwrap();
    AppRecord {
        app_id: id.into(),
        bundle_path: bundle,
        version: version.into(),
        architecture: std::env::consts::ARCH.into(),
        enabled,
        service_state: "installed".into(),
        digest,
        signature_status: "unsigned".into(),
        installed_at: 1,
        updated_at: 1,
        data_path: paths.data,
        config_path: paths.config,
        cache_path: paths.cache,
        log_path: paths.log,
        runtime_path: paths.runtime,
    }
}

#[test]
fn loads_only_enabled_apps_with_matching_verified_bundles() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let (enabled_bundle, enabled_digest) = write_bundle(&root, "org.example.enabled", "1.0.0");
    let (disabled_bundle, disabled_digest) = write_bundle(&root, "org.example.disabled", "1.0.0");
    let mut registry = AppRegistry::load(&registry_path).unwrap();
    registry
        .register(record(
            &root,
            "org.example.enabled",
            enabled_bundle,
            "1.0.0",
            enabled_digest,
            true,
        ))
        .unwrap();
    registry
        .register(record(
            &root,
            "org.example.disabled",
            disabled_bundle,
            "1.0.0",
            disabled_digest,
            false,
        ))
        .unwrap();
    registry.save_atomic(&registry_path).unwrap();

    let apps = AppDiscovery::load_registry(&registry_path).unwrap();

    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].id, "org.example.enabled");
    assert_eq!(apps[0].version, "1.0.0");

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn invalid_enabled_bundle_is_rejected_before_plugins_can_load() {
    let root = temp_root();
    let registry_path = root.join("var/lib/rongos/apps/registry.json");
    fs::create_dir_all(registry_path.parent().unwrap()).unwrap();
    let (bundle, _digest) = write_bundle(&root, "org.example.invalid", "1.0.0");
    let mut registry = AppRegistry::load(&registry_path).unwrap();
    registry
        .register(record(
            &root,
            "org.example.invalid",
            bundle,
            "1.0.0",
            "sha256:bad".into(),
            true,
        ))
        .unwrap();
    registry.save_atomic(&registry_path).unwrap();

    assert!(AppDiscovery::load_registry(&registry_path).is_err());

    fs::remove_dir_all(root).unwrap();
}
