use rongos_app::paths::AppPaths;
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
        "rongos-app-paths-{nonce}-{}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn assert_under(root: &Path, path: &Path) {
    assert!(path.starts_with(root), "{path:?} escaped {root:?}");
}

#[test]
fn derives_separate_bundle_and_mutable_paths_under_the_supplied_root() {
    let root = test_root();
    let paths = AppPaths::for_id(&root, "org.rongos.factory").unwrap();

    assert_eq!(
        paths.bundle,
        root.join("Applications/org.rongos.factory.app")
    );
    assert_eq!(
        paths.data,
        root.join("var/lib/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        paths.cache,
        root.join("var/cache/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        paths.log,
        root.join("var/log/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        paths.runtime,
        root.join("run/rongos/apps/org.rongos.factory")
    );
    assert_eq!(
        paths.config,
        root.join("etc/rongos/apps/org.rongos.factory")
    );

    let all_paths = [
        &paths.bundle,
        &paths.data,
        &paths.config,
        &paths.cache,
        &paths.log,
        &paths.runtime,
    ];
    for path in all_paths {
        assert_under(&root, path);
    }
    for (index, path) in all_paths.iter().enumerate() {
        for other in all_paths.iter().skip(index + 1) {
            assert_ne!(path, other, "derived paths must be pairwise unique");
        }
    }
    assert!(
        !root.exists(),
        "path calculation must not create directories"
    );
}

#[test]
fn rejects_app_ids_that_could_escape_the_application_root() {
    let root = test_root();
    for app_id in ["../escape", "nested/app", "/absolute", ".", "..", ""] {
        assert!(
            AppPaths::for_id(&root, app_id).is_err(),
            "accepted {app_id:?}"
        );
    }
    assert!(!root.exists());
}

#[test]
fn rejects_backslash_and_control_character_app_ids() {
    let root = test_root();
    for app_id in ["nested\\app", "bad\nname", "bad\0name"] {
        assert!(
            AppPaths::for_id(&root, app_id).is_err(),
            "accepted {app_id:?}"
        );
    }
    let _ = fs::remove_dir_all(root);
}
