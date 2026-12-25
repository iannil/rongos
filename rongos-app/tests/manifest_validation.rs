use rongos_app::bundle::Bundle;
use rongos_app::capability::{CapabilityAuthorization, CapabilityGrant, CapabilityName};
use rongos_app::error::AppError;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

fn temp_bundle(name: &str, plist: &str, executable: &[u8]) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "rongos-app-{nonce}-{}-{name}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(root.join("Contents/MacOS")).unwrap();
    fs::write(root.join("Contents/Info.plist"), plist).unwrap();
    let executable_path = root.join("Contents/MacOS/app");
    fs::write(&executable_path, executable).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&executable_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&executable_path, permissions).unwrap();
    }
    root
}

fn valid_plist(extra: &str) -> String {
    let capabilities = if extra.contains("RongOSCapabilities") {
        ""
    } else {
        r#"<key>RongOSCapabilities</key><array></array>"#
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.app</string>
<key>CFBundleName</key><string>Example App</string>
<key>CFBundleVersion</key><string>1.2.3</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleExecutable</key><string>app</string>
<key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
{capabilities}
{extra}
</dict></plist>"#
    )
}

fn remove(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

#[test]
fn opens_and_verifies_a_valid_application_bundle() {
    let root = temp_bundle(
        "valid.app",
        &valid_plist(
            r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>filesystem.read</string><key>authorization</key><string>read_only</string></dict></array>
<key>RongOSContentDigest</key><dict><key>Contents/MacOS/app</key><string>3514cf816e5407a39cb7a1c1e1243f176dda121e06398a8934edb1dc426b0b34</string></dict>"#,
        ),
        b"ignored",
    );
    let bundle = Bundle::open(&root).unwrap();
    assert_eq!(bundle.manifest().id, "com.example.app");
    assert_eq!(
        bundle.executable_path().unwrap(),
        fs::canonicalize(&root).unwrap().join("Contents/MacOS/app")
    );
    assert!(bundle.verify("x86_64").is_ok());
    remove(&root);
}

#[cfg(unix)]
#[test]
fn rejects_executable_symlinks_that_escape_the_bundle_root() {
    use std::os::unix::fs::symlink;

    let root = temp_bundle("symlink-escape.app", &valid_plist(""), b"app");
    let outside = root.with_extension("outside");
    fs::write(&outside, b"outside").unwrap();
    fs::remove_file(root.join("Contents/MacOS/app")).unwrap();
    symlink(&outside, root.join("Contents/MacOS/app")).unwrap();

    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::UnsafePath { .. }));
    remove(&root);
    remove(&outside);
}

#[test]
fn rejects_missing_required_manifest_fields() {
    let root = temp_bundle(
        "missing.app",
        &valid_plist("<key>CFBundleExecutable</key><string>app</string>").replace(
            "<key>CFBundleIdentifier</key><string>com.example.app</string>",
            "",
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::MissingField { field } if field == "CFBundleIdentifier"));
    remove(&root);
}

#[test]
fn requires_cfbundleversion_even_when_short_version_exists() {
    let root = temp_bundle(
        "missing-cfbundleversion.app",
        &valid_plist("").replace("<key>CFBundleVersion</key><string>1.2.3</string>\n", ""),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::MissingField { field } if field == "CFBundleVersion"));
    remove(&root);
}

#[test]
fn rejects_path_traversal_in_cfbundleversion() {
    let root = temp_bundle(
        "unsafe-version.app",
        &valid_plist("").replace(
            "<key>CFBundleVersion</key><string>1.2.3</string>",
            "<key>CFBundleVersion</key><string>../escape</string>",
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::InvalidField { field, .. } if field == "CFBundleVersion"));
    remove(&root);
}

#[test]
fn rejects_unsupported_package_type() {
    let root = temp_bundle(
        "wrong-type.app",
        &valid_plist("").replace("<string>APPL</string>", "<string>TOOL</string>"),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::UnsupportedPackageType { .. }));
    remove(&root);
}

#[test]
fn rejects_unsafe_executable_paths() {
    let root = temp_bundle(
        "unsafe.app",
        &valid_plist("").replace(
            "<key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>",
            "<key>RongOSMainExecutable</key><string>../escape</string>",
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::UnsafePath { .. }));
    remove(&root);
}

#[test]
fn rejects_missing_capabilities_manifest_field() {
    let root = temp_bundle(
        "missing-capabilities.app",
        &valid_plist("").replace("<key>RongOSCapabilities</key><array></array>", ""),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::MissingField { field } if field == "RongOSCapabilities"));
    remove(&root);
}

#[test]
fn rejects_install_hooks_inside_nested_service_arrays() {
    let root = temp_bundle(
        "nested-install-hook.app",
        &valid_plist(
            r#"<key>RongOSServices</key><array><dict><key>name</key><string>worker</string><key>metadata</key><array><array><dict><key>postinstall</key><string>/bin/sh</string></dict></array></array></dict></array>"#,
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::ForbiddenInstallHook { .. }));
    remove(&root);
}

#[test]
fn rejects_duplicate_capabilities() {
    let root = temp_bundle(
        "duplicate-capability.app",
        &valid_plist(
            r#"<key>RongOSCapabilities</key><array>
<dict><key>name</key><string>network.client</string><key>authorization</key><string>read_only</string></dict>
<dict><key>name</key><string>network.client</string><key>authorization</key><string>read_only</string></dict>
</array>"#,
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::Duplicate { kind, .. } if kind == "capability"));
    remove(&root);
}

#[test]
fn rejects_invalid_architecture_names() {
    let root = temp_bundle(
        "invalid-arch.app",
        &valid_plist(r#"<key>RongOSArchitectures</key><array><string>wat-arch</string></array>"#),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::UnsupportedArchitecture { .. }));
    remove(&root);
}

#[test]
fn reports_content_digest_mismatches_with_relative_path_and_values() {
    let root = temp_bundle(
        "digest-mismatch.app",
        &valid_plist(
            r#"<key>RongOSContentDigest</key><dict><key>Contents/MacOS/app</key><string>0000000000000000000000000000000000000000000000000000000000000000</string></dict>"#,
        ),
        b"app",
    );
    let bundle = Bundle::open(&root).unwrap();
    let error = bundle.verify("x86_64").unwrap_err();
    assert!(
        matches!(error, AppError::DigestMismatch { path, expected, actual }
        if path == "Contents/MacOS/app"
            && expected == "0000000000000000000000000000000000000000000000000000000000000000"
            && actual == "a172cedcae47474b615c54d510a5d84a8dea3032e958587430b413538be3f333")
    );
    remove(&root);
}

#[test]
fn rejects_service_names_that_could_escape_config_directory() {
    let root = temp_bundle(
        "unsafe-service-name.app",
        &valid_plist(
            r#"<key>RongOSServices</key><array><dict><key>Name</key><string>../worker</string></dict></array>"#,
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::UnsafePath { field, .. } if field == "RongOSServices.Name"));
    remove(&root);
}

#[test]
fn rejects_application_services_with_install_hooks() {
    let root = temp_bundle(
        "install-hook.app",
        &valid_plist(
            r#"<key>RongOSServices</key><array><dict><key>name</key><string>worker</string><key>preinstall</key><string>/bin/sh</string></dict></array>"#,
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::ForbiddenInstallHook { .. }));
    remove(&root);
}

#[test]
fn rejects_bare_capability_strings_without_explicit_authorization() {
    let root = temp_bundle(
        "bare-capability.app",
        &valid_plist(
            "<key>RongOSCapabilities</key><array><string>filesystem.read</string></array>",
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::InvalidField { field, .. } if field == "RongOSCapabilities"));
    remove(&root);
}

#[test]
fn rejects_unknown_capability_authorization_levels() {
    let root = temp_bundle(
        "unknown-auth.app",
        &valid_plist(
            r#"<key>RongOSCapabilities</key><array><dict><key>name</key><string>network.client</string><key>authorization</key><string>superuser</string></dict></array>"#,
        ),
        b"app",
    );
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(
        error,
        AppError::UnknownCapabilityAuthorization { .. }
    ));
    remove(&root);
}

#[test]
fn capability_grants_match_requested_names_and_authorization() {
    let name = CapabilityName::parse("filesystem.read").unwrap();
    let grant = CapabilityGrant::new(name.clone(), CapabilityAuthorization::Required);
    assert!(grant.allows(&name));
    assert!(!grant.allows(&CapabilityName::parse("filesystem.write").unwrap()));
    assert!(CapabilityName::parse("../escape").is_err());
}

#[test]
fn rejects_option_shaped_service_names() {
    for name in ["--help", "-h", "--root", "-worker"] {
        let fields = format!("<key>RongOSServices</key><array><dict><key>Name</key><string>{name}</string></dict></array>");
        let root = temp_bundle("option-name.app", &valid_plist(&fields), b"app");
        assert!(Bundle::open(&root).is_err(), "{name}");
        remove(&root);
    }
}

#[test]
fn parses_web_resources_from_plist_and_defaults_to_empty() {
    let root = temp_bundle(
        "web-resources.app",
        &valid_plist(r#"<key>RongOSWebResources</key><array><string>Contents/Resources/index.html</string></array>"#),
        b"app",
    );
    fs::create_dir_all(root.join("Contents/Resources")).unwrap();
    fs::write(root.join("Contents/Resources/index.html"), b"<html></html>").unwrap();
    let bundle = Bundle::open(&root).unwrap();
    assert_eq!(
        bundle.manifest().web_resources,
        vec!["Contents/Resources/index.html".to_string()]
    );
    remove(&root);

    let empty_root = temp_bundle("no-web-resources.app", &valid_plist(""), b"app");
    let empty = Bundle::open(&empty_root).unwrap();
    assert!(empty.manifest().web_resources.is_empty());
    remove(&empty_root);
}

#[test]
fn rejects_unsafe_web_resource_paths() {
    for path in ["/etc/passwd", "../escape.html", "Contents/../secret.html", ""] {
        let root = temp_bundle(
            "unsafe-web-resource.app",
            &valid_plist(&format!(
                r#"<key>RongOSWebResources</key><array><string>{path}</string></array>"#
            )),
            b"app",
        );
        let error = Bundle::open(&root).unwrap_err();
        assert!(
            matches!(error, AppError::UnsafePath { ref field, .. } if field == "RongOSWebResources"),
            "{path}: {error:?}"
        );
        remove(&root);
    }
}
