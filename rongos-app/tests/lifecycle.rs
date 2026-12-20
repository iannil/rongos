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
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key><array></array>
{health_key}
</dict></plist>"#
    );
    fs::write(path.join("Contents/Info.plist"), plist).unwrap();
    fs::write(path.join("Contents/MacOS/app"), b"app").unwrap();
    path
}

fn cleanup(path: &Path) {
    let _ = fs::remove_dir_all(path);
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
    fs::write(stored.data_path.join("state.json"), b"keep").unwrap();

    lifecycle.enable(&record.app_id).unwrap();
    assert!(lifecycle.record(&record.app_id).unwrap().enabled);
    lifecycle.disable(&record.app_id).unwrap();
    assert!(!lifecycle.record(&record.app_id).unwrap().enabled);
    lifecycle.remove(&record.app_id).unwrap();
    assert!(stored.data_path.join("state.json").is_file());
    assert!(lifecycle.record(&record.app_id).is_err());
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
