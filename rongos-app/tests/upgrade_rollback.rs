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
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key><array></array>
{health_key}
</dict></plist>"#
    );
    fs::write(path.join("Contents/Info.plist"), plist).unwrap();
    fs::write(path.join("Contents/MacOS/app"), version.as_bytes()).unwrap();
    path
}

#[test]
fn failed_upgrade_restores_previous_version_and_keeps_failed_bundle_diagnostics() {
    let root = root();
    let v1 = bundle(&root, "1.0.0", None);
    let v11 = bundle(&root, "1.1.0", Some("pass"));
    let bad = bundle(&root, "2.0.0", Some("fail"));
    let lifecycle = Lifecycle::new(&root);

    lifecycle.register(&v1).unwrap();
    lifecycle.install("org.example.upgrade").unwrap();
    let upgraded = lifecycle.upgrade(&v11).unwrap();
    assert_eq!(upgraded.version, "1.1.0");
    assert_eq!(
        lifecycle.record("org.example.upgrade").unwrap().version,
        "1.1.0"
    );

    let error = lifecycle.upgrade(&bad).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("health check failed"));
    let record = lifecycle.record("org.example.upgrade").unwrap();
    assert_eq!(record.version, "1.1.0");
    assert!(root
        .join("Applications/.rongos-versions/org.example.upgrade/2.0.0.app")
        .is_dir());
    assert!(record.log_path.join("upgrade-2.0.0.log").is_file());

    let rollback = lifecycle.rollback("org.example.upgrade").unwrap();
    assert_eq!(rollback.version, "1.0.0");
    assert_eq!(
        lifecycle.record("org.example.upgrade").unwrap().version,
        "1.0.0"
    );
    let _ = fs::remove_dir_all(root);
}
