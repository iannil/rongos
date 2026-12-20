use crate::bundle::{Bundle, VerifiedBundle};
use crate::capability::{ApprovalContext, CapabilityPolicy};
use crate::error::AppError;
use crate::paths::AppPaths;
use crate::registry::{AppRecord, AppRegistry};
use crate::service::ServiceUnit;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeResult {
    pub app_id: String,
    pub previous_version: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackResult {
    pub app_id: String,
    pub version: String,
}

#[derive(Clone, Debug)]
pub struct Lifecycle {
    root: PathBuf,
    host_arch: String,
}

impl Lifecycle {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            host_arch: host_architecture(),
        }
    }

    pub fn with_host_arch(root: impl AsRef<Path>, host_arch: impl Into<String>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            host_arch: host_arch.into(),
        }
    }

    pub fn registry_path(&self) -> PathBuf {
        self.root.join("var/lib/rongos/apps/registry.json")
    }

    pub fn record(&self, app_id: &str) -> Result<AppRecord, AppError> {
        let registry = self.load_registry()?;
        registry
            .apps
            .get(app_id)
            .cloned()
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })
    }

    pub fn register(&self, bundle_path: &Path) -> Result<AppRecord, AppError> {
        let bundle = Bundle::open(bundle_path)?;
        let verified = bundle.verify(&self.host_arch)?;
        let app_id = verified.manifest.id.clone();
        let paths = AppPaths::for_id(&self.root, &app_id)?;
        let mut registry = self.load_registry()?;
        let now = now();
        let record = AppRecord {
            app_id: app_id.clone(),
            bundle_path: paths.bundle.clone(),
            version: verified.manifest.version.clone(),
            architecture: self.host_arch.clone(),
            enabled: false,
            service_state: "registered".to_string(),
            digest: executable_digest(&verified.executable)?,
            signature_status: if verified.manifest.signature.is_some() {
                "present".to_string()
            } else {
                "unsigned".to_string()
            },
            installed_at: now,
            updated_at: now,
            data_path: paths.data.clone(),
            config_path: paths.config.clone(),
            cache_path: paths.cache.clone(),
            log_path: paths.log.clone(),
            runtime_path: paths.runtime.clone(),
        };
        registry.register(record.clone())?;

        let staged = paths
            .bundle
            .with_file_name(format!(".{app_id}.app.registering"));
        remove_path(&staged)?;
        if let Err(error) = copy_tree(&verified.root, &staged) {
            remove_path(&staged)?;
            return Err(error);
        }
        if paths.bundle.exists() {
            remove_path(&staged)?;
            return Err(AppError::Duplicate {
                kind: "bundle",
                name: app_id,
            });
        }
        if let Err(error) =
            fs::rename(&staged, &paths.bundle).map_err(|source| AppError::io(&paths.bundle, source))
        {
            remove_path(&staged)?;
            return Err(error);
        }
        let registry_path = self.registry_path();
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
        }
        if let Err(error) = registry.save_atomic(&registry_path) {
            remove_path(&paths.bundle)?;
            return Err(error);
        }
        Ok(record)
    }

    pub fn verify(&self, app_id: &str) -> Result<VerifiedBundle, AppError> {
        let record = self.record(app_id)?;
        Bundle::open(&record.bundle_path)?.verify(&self.host_arch)
    }

    pub fn install(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        let verified = self.verify(app_id)?;
        if record.service_state == "removed" {
            return Err(AppError::NotInstalled {
                app_id: app_id.to_string(),
            });
        }
        let paths = paths_for_record(&record);
        let created = [
            paths.data.clone(),
            paths.config.clone(),
            paths.cache.clone(),
            paths.log.clone(),
            paths.runtime.clone(),
        ];
        if let Err(error) = create_directories(&created) {
            cleanup_new_directories(&created);
            return Err(error);
        }
        if let Err(error) = authorize_and_render(&verified, &paths) {
            cleanup_new_directories(&created);
            return Err(error);
        }
        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        current.service_state = "installed".to_string();
        current.updated_at = now();
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            cleanup_new_directories(&created);
            return Err(error);
        }
        Ok(())
    }

    pub fn enable(&self, app_id: &str) -> Result<(), AppError> {
        self.update_state(app_id, true, "enabled")
    }

    pub fn disable(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        current.enabled = false;
        current.service_state = "disabled".to_string();
        current.updated_at = now();
        registry.save_atomic(&self.registry_path())
    }

    pub fn launch(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        if !record.enabled {
            return Err(AppError::NotEnabled {
                app_id: app_id.to_string(),
            });
        }
        let bundle = Bundle::open(&record.bundle_path)?;
        if !health_check(&bundle, &record.log_path, &record.version)? {
            return Err(AppError::HealthCheckFailed {
                app_id: app_id.to_string(),
                version: record.version.clone(),
                diagnostics: record
                    .log_path
                    .join(format!("health-{}.log", record.version)),
            });
        }
        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        current.service_state = "running".to_string();
        current.updated_at = now();
        registry.save_atomic(&self.registry_path())
    }

    pub fn stop(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        current.service_state = if current.enabled {
            "enabled"
        } else {
            "disabled"
        }
        .to_string();
        current.updated_at = now();
        registry.save_atomic(&self.registry_path())
    }

    pub fn remove(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        let paths = paths_for_record(&record);
        let trash = self
            .root
            .join("Applications")
            .join(format!(".{app_id}.app.removing"));
        remove_path(&trash)?;
        if paths.bundle.exists() {
            fs::rename(&paths.bundle, &trash)
                .map_err(|source| AppError::io(&paths.bundle, source))?;
        }
        let mut registry = self.load_registry()?;
        registry.apps.remove(app_id);
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            if trash.exists() {
                let _ = fs::rename(&trash, &paths.bundle);
            }
            return Err(error);
        }
        for path in [&paths.config, &paths.cache, &paths.log, &paths.runtime] {
            remove_path(path)?;
        }
        remove_path(&trash)
    }

    pub fn upgrade(&self, bundle_path: &Path) -> Result<UpgradeResult, AppError> {
        let incoming = Bundle::open(bundle_path)?;
        let verified = incoming.verify(&self.host_arch)?;
        let app_id = verified.manifest.id.clone();
        let old = self.record(&app_id)?;
        ensure_installed(&old)?;
        let paths = paths_for_record(&old);
        let incoming_digest = executable_digest(&verified.executable)?;
        create_directories(&[paths.log.clone()])?;
        let versions = self.version_root(&app_id);
        fs::create_dir_all(&versions).map_err(|source| AppError::io(&versions, source))?;
        let incoming_archive = versions.join(format!("{}.app", verified.manifest.version));
        remove_path(&incoming_archive)?;
        copy_tree(&verified.root, &incoming_archive)?;
        if !health_check_at(
            &incoming_archive,
            &verified.manifest,
            &paths.log,
            &verified.manifest.version,
        )? {
            let diagnostics = paths
                .log
                .join(format!("upgrade-{}.log", verified.manifest.version));
            write_diagnostics(&diagnostics, "health check failed")?;
            write_marker(&incoming_archive)?;
            return Err(AppError::HealthCheckFailed {
                app_id,
                version: verified.manifest.version.clone(),
                diagnostics,
            });
        }

        let old_archive = versions.join(format!("{}.app", old.version));
        remove_path(&old_archive)?;
        fs::rename(&paths.bundle, &old_archive)
            .map_err(|source| AppError::io(&paths.bundle, source))?;
        let staged = paths
            .bundle
            .with_file_name(format!(".{}.app.upgrading", old.app_id));
        remove_path(&staged)?;
        if let Err(error) = copy_tree(&incoming_archive, &staged) {
            let _ = fs::rename(&old_archive, &paths.bundle);
            return Err(error);
        }
        if let Err(error) =
            fs::rename(&staged, &paths.bundle).map_err(|source| AppError::io(&paths.bundle, source))
        {
            remove_path(&staged)?;
            let _ = fs::rename(&old_archive, &paths.bundle);
            return Err(error);
        }

        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(&app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.clone(),
            })?;
        current.version = verified.manifest.version.clone();
        current.digest = incoming_digest;
        current.signature_status = if verified.manifest.signature.is_some() {
            "present"
        } else {
            "unsigned"
        }
        .to_string();
        current.updated_at = now();
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            remove_path(&paths.bundle)?;
            let _ = fs::rename(&old_archive, &paths.bundle);
            return Err(error);
        }
        Ok(UpgradeResult {
            app_id,
            previous_version: old.version,
            version: verified.manifest.version,
        })
    }

    pub fn rollback(&self, app_id: &str) -> Result<RollbackResult, AppError> {
        let current = self.record(app_id)?;
        ensure_installed(&current)?;
        let versions = self.version_root(app_id);
        if !versions.is_dir() {
            return Err(AppError::NoRollbackVersion {
                app_id: app_id.to_string(),
            });
        }
        let previous = fs::read_dir(&versions)
            .map_err(|source| AppError::io(&versions, source))?
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("app"))
            .filter(|entry| !entry.path().with_extension("failed").exists())
            .filter_map(|entry| {
                let version = entry.path().file_stem()?.to_str()?.to_string();
                (version != current.version).then_some((version, entry.path()))
            })
            .max_by(|left, right| left.0.cmp(&right.0))
            .ok_or_else(|| AppError::NoRollbackVersion {
                app_id: app_id.to_string(),
            })?;
        let current_archive = versions.join(format!("{}.app", current.version));
        remove_path(&current_archive)?;
        fs::rename(&current.bundle_path, &current_archive)
            .map_err(|source| AppError::io(&current.bundle_path, source))?;
        let staged = current
            .bundle_path
            .with_file_name(format!(".{app_id}.app.rollback"));
        remove_path(&staged)?;
        if let Err(error) = copy_tree(&previous.1, &staged) {
            let _ = fs::rename(&current_archive, &current.bundle_path);
            return Err(error);
        }
        fs::rename(&staged, &current.bundle_path)
            .map_err(|source| AppError::io(&current.bundle_path, source))?;
        let mut registry = self.load_registry()?;
        let record = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        record.version = previous.0.clone();
        record.updated_at = now();
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            remove_path(&current.bundle_path)?;
            let _ = fs::rename(&current_archive, &current.bundle_path);
            return Err(error);
        }
        Ok(RollbackResult {
            app_id: app_id.to_string(),
            version: previous.0,
        })
    }

    fn load_registry(&self) -> Result<AppRegistry, AppError> {
        AppRegistry::load(&self.registry_path())
    }

    fn version_root(&self, app_id: &str) -> PathBuf {
        self.root.join("Applications/.rongos-versions").join(app_id)
    }

    fn update_state(&self, app_id: &str, enabled: bool, state: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        let mut registry = self.load_registry()?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        current.enabled = enabled;
        current.service_state = state.to_string();
        current.updated_at = now();
        registry.save_atomic(&self.registry_path())
    }
}

fn paths_for_record(record: &AppRecord) -> AppPaths {
    AppPaths {
        bundle: record.bundle_path.clone(),
        data: record.data_path.clone(),
        config: record.config_path.clone(),
        cache: record.cache_path.clone(),
        log: record.log_path.clone(),
        runtime: record.runtime_path.clone(),
    }
}

fn ensure_installed(record: &AppRecord) -> Result<(), AppError> {
    if matches!(record.service_state.as_str(), "registered" | "unregistered") {
        return Err(AppError::NotInstalled {
            app_id: record.app_id.clone(),
        });
    }
    Ok(())
}

fn authorize_and_render(bundle: &VerifiedBundle, paths: &AppPaths) -> Result<(), AppError> {
    let policy = CapabilityPolicy::from_manifest(&bundle.manifest)?;
    for grant in &bundle.manifest.capabilities {
        policy.authorize(grant.name.as_str(), ApprovalContext::default())?;
    }
    for service in &bundle.manifest.services {
        let unit = ServiceUnit::render(&bundle.manifest, service, paths)?;
        let service_path = paths.config.join(format!("{}.service", service.name));
        fs::write(&service_path, unit).map_err(|source| AppError::io(&service_path, source))?;
    }
    Ok(())
}

fn health_check(bundle: &Bundle, log_dir: &Path, version: &str) -> Result<bool, AppError> {
    health_check_at(&bundle_path(bundle), bundle.manifest(), log_dir, version)
}

fn health_check_at(
    root: &Path,
    manifest: &crate::manifest::AppManifest,
    log_dir: &Path,
    version: &str,
) -> Result<bool, AppError> {
    let Some(check) = manifest.health_check.as_deref() else {
        return Ok(true);
    };
    let normalized = check.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "pass" | "true" | "ok") {
        return Ok(true);
    }
    let diagnostics = log_dir.join(format!("health-{version}.log"));
    if matches!(normalized.as_str(), "fail" | "false") {
        write_diagnostics(&diagnostics, "health check failed")?;
        return Ok(false);
    }
    let relative = crate::paths::RelativePath::parse("RongOSHealthCheck", check)?;
    let executable = root.join("Contents/MacOS").join(relative.as_path());
    let result = Command::new(&executable).output();
    let passed = result.as_ref().is_ok_and(|output| output.status.success());
    if !passed {
        write_diagnostics(&diagnostics, "health check failed")?;
    }
    Ok(passed)
}

fn bundle_path(bundle: &Bundle) -> PathBuf {
    // Bundle::open canonicalizes its root. Re-open is avoided by using the executable's parent chain.
    bundle
        .executable_path()
        .unwrap_or_default()
        .ancestors()
        .nth(3)
        .unwrap_or(Path::new("/"))
        .to_path_buf()
}

fn write_diagnostics(path: &Path, message: &str) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
    }
    fs::write(path, message.as_bytes()).map_err(|source| AppError::io(path, source))
}

fn write_marker(bundle: &Path) -> Result<(), AppError> {
    let marker = bundle.with_extension("failed");
    fs::write(&marker, b"failed health check").map_err(|source| AppError::io(marker, source))
}

fn create_directories(paths: &[PathBuf]) -> Result<(), AppError> {
    for path in paths {
        fs::create_dir_all(path).map_err(|source| AppError::io(path, source))?;
    }
    Ok(())
}

fn cleanup_new_directories(paths: &[PathBuf]) {
    for path in paths.iter().skip(1) {
        let _ = fs::remove_dir_all(path);
    }
}

fn copy_tree(source: &Path, destination: &Path) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(source).map_err(|error| AppError::io(source, error))?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::InvalidField {
            field: "bundle".to_string(),
            reason: "symlinks are not allowed".to_string(),
        });
    }
    if metadata.is_dir() {
        fs::create_dir_all(destination).map_err(|error| AppError::io(destination, error))?;
        for entry in fs::read_dir(source).map_err(|error| AppError::io(source, error))? {
            let entry = entry.map_err(|error| AppError::io(source, error))?;
            copy_tree(&entry.path(), &destination.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|error| AppError::io(parent, error))?;
        }
        fs::copy(source, destination).map_err(|error| AppError::io(destination, error))?;
    }
    Ok(())
}

fn remove_path(path: &Path) -> Result<(), AppError> {
    if !path.exists() {
        return Ok(());
    }
    let result = if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    result.map_err(|source| AppError::io(path, source))
}

fn executable_digest(path: &Path) -> Result<String, AppError> {
    let bytes = fs::read(path).map_err(|source| AppError::io(path, source))?;
    Ok(format!(
        "sha256:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn host_architecture() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "x86_64".to_string(),
        "aarch64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}
