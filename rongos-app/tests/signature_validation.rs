use rongos_app::bundle::Bundle;
use rongos_app::error::AppError;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn bundle() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "rongos-signature-{nonce}-{}.app",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(root.join("Contents/MacOS")).unwrap();
    fs::write(root.join("Contents/MacOS/app"), b"app").unwrap();
    fs::write(root.join("Contents/Info.plist"), r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.signature</string>
<key>CFBundleName</key><string>Signature</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key><array></array>
<key>RongOSSignature</key><string>arbitrary</string>
</dict></plist>"#).unwrap();
    root
}

#[test]
fn arbitrary_signature_is_rejected_instead_of_recorded_as_signed() {
    let root = bundle();
    let error = Bundle::open(&root).unwrap().verify("x86_64").unwrap_err();
    assert!(matches!(error, AppError::InvalidSignature));
    let _ = fs::remove_dir_all(root);
}
