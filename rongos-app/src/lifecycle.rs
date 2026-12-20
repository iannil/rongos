use crate::bundle::{architecture_matches, normalize_architecture, Bundle, VerifiedBundle};
use crate::capability::{
    ApprovalContext, CapabilityAuthorization, CapabilityName, CapabilityPolicy,
};
use crate::error::AppError;
use crate::paths::AppPaths;
use crate::registry::{AppRecord, AppRegistry};
use crate::service::ServiceUnit;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_JOURNAL_ID: AtomicU64 = AtomicU64::new(0);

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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RemovalJournal {
    record: AppRecord,
    phase: String,
    #[serde(default)]
    moved: Option<Vec<String>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VersionJournal {
    record: AppRecord,
    #[serde(default = "default_version_phase")]
    phase: String,
    current_bundle: PathBuf,
    old_archive: PathBuf,
    config_path: PathBuf,
    config_backup: PathBuf,
    config_had_previous: bool,
}

fn default_version_phase() -> String {
    "pre_mutation".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RegisterJournal {
    record: AppRecord,
    staged_bundle: PathBuf,
    target_bundle: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InstallJournal {
    record: AppRecord,
    config_path: PathBuf,
    config_backup: PathBuf,
    config_had_previous: bool,
    phase: String,
    #[serde(default)]
    original_metadata: std::collections::BTreeMap<String, DirectoryMetadata>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DirectoryMetadata {
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    readonly: bool,
}

fn mutable_directories(paths: &AppPaths) -> [(&'static str, &Path); 5] {
    [
        ("data", &paths.data),
        ("config", &paths.config),
        ("cache", &paths.cache),
        ("log", &paths.log),
        ("runtime", &paths.runtime),
    ]
}

impl DirectoryMetadata {
    fn capture(path: &Path) -> Result<Self, AppError> {
        let metadata = fs::symlink_metadata(path).map_err(|e| AppError::io(path, e))?;
        if !metadata.is_dir() {
            return Err(AppError::NotDirectory(path.to_owned()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(Self {
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: metadata.mode() & 0o7777,
                dev: metadata.dev() as u64,
                ino: metadata.ino(),
            })
        }
        #[cfg(not(unix))]
        Ok(Self {
            readonly: metadata.permissions().readonly(),
        })
    }

    fn restore(&self, path: &Path) -> Result<(), AppError> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
            let dir = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(path)
                .map_err(|e| AppError::io(path, e))?;
            let metadata = dir.metadata().map_err(|e| AppError::io(path, e))?;
            if self.dev != metadata.dev() as u64 || self.ino != metadata.ino() || self.mode > 0o7777
            {
                return Err(AppError::InvalidField {
                    field: "install_journal".into(),
                    reason: "invalid directory metadata or replaced directory".into(),
                });
            }
            let owner_changed = (metadata.uid(), metadata.gid()) != (self.uid, self.gid);
            // The open directory pins the same inode for both operations. chown may clear setgid.
            if owner_changed && unsafe { libc::fchown(dir.as_raw_fd(), self.uid, self.gid) } != 0 {
                return Err(AppError::io(path, std::io::Error::last_os_error()));
            }
            if owner_changed || metadata.mode() & 0o7777 != self.mode {
                dir.set_permissions(fs::Permissions::from_mode(self.mode))
                    .map_err(|e| AppError::io(path, e))?;
            }
        }
        #[cfg(not(unix))]
        {
            let mut permissions = fs::symlink_metadata(path)
                .map_err(|e| AppError::io(path, e))?
                .permissions();
            permissions.set_readonly(self.readonly);
            fs::set_permissions(path, permissions).map_err(|e| AppError::io(path, e))?;
        }
        Ok(())
    }
}

impl InstallJournal {
    fn persist(&mut self, path: &Path, phase: &str) -> Result<(), AppError> {
        self.phase = phase.into();
        let bytes = serde_json::to_vec(self).map_err(|source| AppError::RegistrySerialize {
            path: path.into(),
            source,
        })?;
        write_durable(path, &bytes)
    }

    fn undo(&mut self, root: &Path, paths: &AppPaths, journal_path: &Path) -> Result<(), AppError> {
        validate_mutable_paths(root, paths)?;
        let backup = artifact_exists(&self.config_backup)?;
        let generated = artifact_exists(&self.config_path)?;
        if backup {
            validate_recovery_artifact(&self.config_backup, true)?;
        }
        if generated {
            validate_recovery_artifact(&self.config_path, true)?;
        }
        if self.config_had_previous
            && !backup
            && !(generated && matches!(self.phase.as_str(), "prepared" | "restoring"))
        {
            return Err(AppError::InvalidField {
                field: "install_journal".into(),
                reason: "config backup is missing during recovery".into(),
            });
        }
        if backup || self.phase != "prepared" {
            self.persist(journal_path, "restoring")?;
            restore_config(
                &self.config_path,
                &self.config_backup,
                self.config_had_previous,
            )?;
        }
        // Derive all targets locally. A journal key is never interpreted as a path.
        for (key, path) in mutable_directories(paths) {
            if let Some(saved) = self.original_metadata.get(key) {
                saved.restore(path)?;
            }
        }
        Ok(())
    }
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
            host_arch: normalize_architecture(&host_arch.into()).to_owned(),
        }
    }

    pub fn registry_path(&self) -> PathBuf {
        self.root.join("var/lib/rongos/apps/registry.json")
    }

    pub fn list(&self) -> Result<Vec<AppRecord>, AppError> {
        Ok(self.load_registry()?.apps.into_values().collect())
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
        validate_mutable_paths(&self.root, &paths)?;
        let mut registry = self.load_registry()?;
        let now = now();
        let record = AppRecord {
            app_id: app_id.clone(),
            bundle_path: paths.bundle.clone(),
            version: verified.manifest.version.clone(),
            architecture: self.host_arch.clone(),
            enabled: false,
            service_state: "registered".to_string(),
            digest: verified_bundle_digest(&verified)?,
            signature_status: verified_signature_status(
                verified.manifest.signature.as_ref(),
                &verified.executable,
            )?,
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
        let register_journal = self
            .root
            .join("Applications/.rongos-transactions")
            .join(format!("register-{app_id}.json"));
        if let Some(parent) = register_journal.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
        }
        let journal = RegisterJournal {
            record: record.clone(),
            staged_bundle: staged.clone(),
            target_bundle: paths.bundle.clone(),
        };
        write_durable(
            &register_journal,
            &serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                path: register_journal.clone(),
                source,
            })?,
        )?;
        if let Err(error) =
            fs::rename(&staged, &paths.bundle).map_err(|source| AppError::io(&paths.bundle, source))
        {
            remove_path(&staged)?;
            remove_path(&register_journal)?;
            return Err(error);
        }
        make_tree_read_only(&paths.bundle)?;
        let registry_path = self.registry_path();
        if let Some(parent) = registry_path.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
        }
        if let Err(error) = registry.save_atomic(&registry_path) {
            remove_path(&paths.bundle)?;
            remove_path(&register_journal)?;
            return Err(error);
        }
        remove_path(&register_journal)?;
        Ok(record)
    }

    pub fn verify_path(&self, bundle_path: &Path) -> Result<VerifiedBundle, AppError> {
        Bundle::open(bundle_path)?.verify(&self.host_arch)
    }

    pub fn verify(&self, app_id: &str) -> Result<VerifiedBundle, AppError> {
        let record = self.record(app_id)?;
        self.verify_record(&record)
    }

    fn verify_record(&self, record: &AppRecord) -> Result<VerifiedBundle, AppError> {
        validate_real_path_ancestors(&self.root, &record.bundle_path)?;
        validate_recovery_artifact(&record.bundle_path, true)?;
        verify_installed_modes(&record.bundle_path)?;
        let verified = self.verify_path(&record.bundle_path)?;
        let digest = verified_bundle_digest(&verified)?;
        let signature =
            verified_signature_status(verified.manifest.signature.as_ref(), &verified.executable)?;
        if verified.manifest.id != record.app_id
            || verified.manifest.version != record.version
            || !architecture_matches(&verified.manifest.architectures, &record.architecture)
            || digest != record.digest
            || signature != record.signature_status
        {
            return Err(AppError::InvalidField {
                field: "registry_binding".to_string(),
                reason: "registered Bundle metadata or content does not match registry".to_string(),
            });
        }
        Ok(verified)
    }

    pub fn install(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        let verified = self.verify_record(&record)?;
        if record.service_state == "removed" {
            return Err(AppError::NotInstalled {
                app_id: app_id.to_string(),
            });
        }
        let paths = paths_for_record(&record);
        validate_mutable_paths(&self.root, &paths)?;
        let service_units = authorized_services(&verified, &paths)?;
        let mut original_metadata = std::collections::BTreeMap::new();
        for (key, path) in mutable_directories(&paths) {
            if artifact_exists(path)? {
                original_metadata.insert(key.to_owned(), DirectoryMetadata::capture(path)?);
            }
        }
        let generated_config = paths.config.join(".generated");
        let config_backup = paths.config.join(".generated.previous");
        let had_config = artifact_exists(&generated_config)?;
        if had_config {
            validate_recovery_artifact(&generated_config, true)?;
        }
        if artifact_exists(&config_backup)? {
            return Err(AppError::InvalidField {
                field: "config_backup".into(),
                reason: "unclaimed generated config backup".into(),
            });
        }
        let directory = self.root.join("Applications/.rongos-transactions");
        fs::create_dir_all(&directory).map_err(|e| AppError::io(&directory, e))?;
        let journal_path = directory.join(format!("install-{app_id}.json"));
        let mut journal = InstallJournal {
            record,
            config_path: generated_config.clone(),
            config_backup: config_backup.clone(),
            config_had_previous: had_config,
            phase: String::new(),
            original_metadata,
        };
        let mutable_paths = mutable_directories(&paths).map(|(_, path)| path.to_owned());
        let created = create_directories(&mutable_paths)?;
        let staged = match stage_service_config(&paths.config, app_id, &service_units) {
            Ok(staged) => staged,
            Err(error) => {
                cleanup_new_directories(&created);
                return Err(error);
            }
        };
        if let Err(error) = journal.persist(&journal_path, "prepared") {
            remove_path(&staged)?;
            cleanup_new_directories(&created);
            return Err(error);
        }
        let result = (|| {
            let mut registry = AppRegistry::load(&self.registry_path())?;
            let current = registry
                .apps
                .get_mut(app_id)
                .ok_or_else(|| AppError::UnknownApp {
                    app_id: app_id.to_owned(),
                })?;
            if had_config {
                fs::rename(&generated_config, &config_backup)
                    .map_err(|e| AppError::io(&generated_config, e))?;
            }
            journal.persist(&journal_path, "backup_created")?;
            fs::rename(&staged, &generated_config)
                .map_err(|e| AppError::io(&generated_config, e))?;
            journal.persist(&journal_path, "config_switched")?;
            prepare_mutable_directories(&mutable_paths, &verified.manifest)?;
            current.service_state = "installed".into();
            // Even a same-second reinstall must produce a distinguishable commit.
            current.updated_at =
                now().max(journal.record.updated_at.checked_add(1).ok_or_else(|| {
                    AppError::InvalidField {
                        field: "updated_at".into(),
                        reason: "install timestamp overflow".into(),
                    }
                })?);
            registry.save_atomic(&self.registry_path())
        })();
        if let Err(error) = result {
            journal.undo(&self.root, &paths, &journal_path)?;
            remove_path(&staged)?;
            remove_path(&journal_path)?;
            cleanup_new_directories(&created);
            return Err(error);
        }
        remove_path(&config_backup)?;
        remove_path(&journal_path)?;
        Ok(())
    }

    pub fn enable(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        let verified = self.verify(app_id)?;
        let digest = verified_bundle_digest(&verified)?;
        if digest != record.digest {
            return Err(AppError::InvalidField {
                field: "digest".to_string(),
                reason: "Bundle executable changed since registration".to_string(),
            });
        }
        let _ =
            verified_signature_status(verified.manifest.signature.as_ref(), &verified.executable)?;
        authorize_enabled_capabilities(&self.root, &record, &verified.manifest)?;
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
        Err(AppError::SupervisorUnavailable {
            app_id: app_id.to_string(),
        })
    }

    pub fn doctor(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        let verified = self.verify(app_id)?;
        if verified_bundle_digest(&verified)? != record.digest {
            return Err(AppError::InvalidField {
                field: "digest".to_string(),
                reason: "stored digest does not match current Bundle".to_string(),
            });
        }
        let paths = paths_for_record(&record);
        let _ = authorized_services(&verified, &paths)?;
        let passed = health_check_at(
            &record.bundle_path,
            &verified.manifest,
            &record.log_path,
            &record.version,
            &self.host_arch,
        )?;
        if passed {
            Ok(())
        } else {
            Err(AppError::HealthCheckFailed {
                app_id: app_id.to_string(),
                version: record.version.clone(),
                diagnostics: record
                    .log_path
                    .join(format!("health-{}.log", record.version)),
            })
        }
    }

    pub fn stop(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        ensure_installed(&record)?;
        Err(AppError::SupervisorUnavailable {
            app_id: app_id.to_string(),
        })
    }

    pub fn remove(&self, app_id: &str) -> Result<(), AppError> {
        let record = self.record(app_id)?;
        let paths = paths_for_record(&record);
        validate_mutable_paths(&self.root, &paths)?;
        let transaction = self
            .root
            .join("Applications")
            .join(format!(".{app_id}.removing"));
        // An existing transaction may still own artifacts even if its journal is missing.
        fs::create_dir(&transaction).map_err(|source| AppError::io(&transaction, source))?;
        let journal = transaction.join("record.json");
        let record_bytes = serde_json::to_vec(&RemovalJournal {
            record: record.clone(),
            phase: "pre_commit".to_string(),
            moved: Some(Vec::new()),
        })
        .map_err(|source| AppError::RegistrySerialize {
            path: journal.clone(),
            source,
        })?;
        write_durable(&journal, &record_bytes)?;
        let movable = [
            ("bundle", paths.bundle.as_path()),
            ("config", paths.config.as_path()),
            ("cache", paths.cache.as_path()),
            ("log", paths.log.as_path()),
            ("runtime", paths.runtime.as_path()),
        ];
        let mut moved = Vec::new();
        for (name, source) in movable {
            if artifact_exists(source)? {
                if name == "bundle" {
                    make_tree_writable(source)?;
                }
                let destination = transaction.join(name);
                if let Err(error) =
                    fs::rename(source, &destination).map_err(|error| AppError::io(source, error))
                {
                    let restore_error = restore_moved(&moved).err();
                    if restore_error.is_none() {
                        let _ = remove_path(&transaction);
                    }
                    return Err(restore_error.unwrap_or(error));
                }
                moved.push((source.to_path_buf(), destination));
                let moved_names: Vec<String> = moved
                    .iter()
                    .filter_map(|(_, destination)| {
                        destination
                            .file_name()
                            .and_then(|name| name.to_str())
                            .map(str::to_string)
                    })
                    .collect();
                let journal_bytes = serde_json::to_vec(&RemovalJournal {
                    record: record.clone(),
                    phase: "pre_commit".to_string(),
                    moved: Some(moved_names),
                })
                .map_err(|source| AppError::RegistrySerialize {
                    path: journal.clone(),
                    source,
                })?;
                if let Err(error) = write_durable(&journal, &journal_bytes) {
                    let restore_error = restore_moved(&moved).err();
                    if restore_error.is_none() {
                        let _ = remove_path(&transaction);
                    }
                    return Err(restore_error.unwrap_or(error));
                }
            }
        }
        let moved_names: Vec<String> = moved
            .iter()
            .filter_map(|(_, destination)| {
                destination
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map(str::to_string)
            })
            .collect();
        write_durable(
            &journal,
            &serde_json::to_vec(&RemovalJournal {
                record: record.clone(),
                phase: "pre_commit".to_string(),
                moved: Some(moved_names.clone()),
            })
            .map_err(|source| AppError::RegistrySerialize {
                path: journal.clone(),
                source,
            })?,
        )?;
        let mut registry = match AppRegistry::load(&self.registry_path()) {
            Ok(registry) => registry,
            Err(error) => {
                let restore_error = restore_moved(&moved).err();
                if restore_error.is_none() {
                    let _ = remove_path(&transaction);
                }
                return Err(restore_error.unwrap_or(error));
            }
        };
        registry.apps.remove(app_id);
        let committed_journal = serde_json::to_vec(&RemovalJournal {
            record: record.clone(),
            phase: "committed".to_string(),
            moved: Some(moved_names),
        })
        .map_err(|source| AppError::RegistrySerialize {
            path: journal.clone(),
            source,
        })?;
        write_durable(&journal, &committed_journal)?;
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            return Err(error);
        }
        if let Err(cleanup_error) = remove_path(&transaction) {
            return Err(cleanup_error);
        }
        Ok(())
    }

    pub fn upgrade(&self, bundle_path: &Path) -> Result<UpgradeResult, AppError> {
        let incoming = Bundle::open(bundle_path)?;
        let verified = incoming.verify(&self.host_arch)?;
        let app_id = verified.manifest.id.clone();
        let old = self.record(&app_id)?;
        ensure_installed(&old)?;
        let active = self.verify_record(&old)?;
        if old.version == verified.manifest.version {
            return Err(AppError::InvalidField {
                field: "CFBundleVersion".to_string(),
                reason: "upgrade version must differ from the current version".to_string(),
            });
        }
        let paths = paths_for_record(&old);
        validate_mutable_paths(&self.root, &paths)?;
        authorized_services(&active, &paths)?;
        if old.enabled {
            authorize_enabled_capabilities(&self.root, &old, &verified.manifest)?;
        }
        let incoming_digest = verified_bundle_digest(&verified)?;
        let service_units = authorized_services(&verified, &paths)?;
        let _ = create_directories(std::slice::from_ref(&paths.log))?;
        let versions = self.version_root(&app_id);
        validate_transaction_roots(&self.root, &versions)?;
        fs::create_dir_all(&versions).map_err(|source| AppError::io(&versions, source))?;
        let generated_config = paths.config.join(".generated");
        let config_backup = paths.config.join(".generated.previous");
        remove_path(&config_backup)?;
        let had_config = generated_config.exists();
        let old_archive = versions.join(format!("{}.app", old.version));
        let journal_path = self.version_journal_path(&app_id);
        if let Some(parent) = journal_path.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
        }
        let mut journal = VersionJournal {
            record: old.clone(),
            phase: "pre_archive".to_string(),
            current_bundle: paths.bundle.clone(),
            old_archive: old_archive.clone(),
            config_path: generated_config.clone(),
            config_backup: config_backup.clone(),
            config_had_previous: had_config,
        };
        write_durable(
            &journal_path,
            &serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                path: journal_path.clone(),
                source,
            })?,
        )?;
        let incoming_archive = versions.join(format!("{}.app", verified.manifest.version));
        let staging = versions.join(format!(".{}.incoming-{}.app", app_id, std::process::id()));
        remove_path(&staging)?;
        if let Err(error) = copy_tree(&verified.root, &staging) {
            let _ = remove_path(&staging);
            return Err(error);
        }
        let _staged_bundle =
            match Bundle::open(&staging).and_then(|bundle| bundle.verify(&self.host_arch)) {
                Ok(bundle) => bundle,
                Err(error) => {
                    let _ = remove_path(&staging);
                    return Err(error);
                }
            };
        make_tree_read_only(&staging)?;
        let health_result = health_check_at(
            &staging,
            &verified.manifest,
            &paths.log,
            &verified.manifest.version,
            &self.host_arch,
        );
        let health_passed = match health_result {
            Ok(passed) => passed,
            Err(error) => {
                write_marker(&staging)?;
                return Err(error);
            }
        };
        if !health_passed {
            let diagnostics = paths
                .log
                .join(format!("upgrade-{}.log", verified.manifest.version));
            let health_diagnostics = paths
                .log
                .join(format!("health-{}.log", verified.manifest.version));
            let details = fs::read(&health_diagnostics).unwrap_or_else(|_| {
                b"exit_status=1\nstdout=\nstderr=health check failed\n".to_vec()
            });
            fs::write(&diagnostics, details)
                .map_err(|source| AppError::io(&diagnostics, source))?;
            write_marker(&staging)?;
            return Err(AppError::HealthCheckFailed {
                app_id,
                version: verified.manifest.version.clone(),
                diagnostics,
            });
        }
        remove_path(&incoming_archive)?;
        fs::rename(&staging, &incoming_archive)
            .map_err(|source| AppError::io(&incoming_archive, source))?;
        journal.phase = "archive_committed".to_string();
        write_durable(
            &journal_path,
            &serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                path: journal_path.clone(),
                source,
            })?,
        )?;

        let staged_config = match stage_service_config(&paths.config, &app_id, &service_units) {
            Ok(staged) => staged,
            Err(error) => {
                write_marker(&incoming_archive)?;
                return Err(error);
            }
        };
        if had_config {
            if let Err(error) = fs::rename(&generated_config, &config_backup)
                .map_err(|source| AppError::io(&paths.config, source))
            {
                write_marker(&incoming_archive)?;
                return Err(error);
            }
        }
        if let Err(error) = fs::rename(&staged_config, &generated_config)
            .map_err(|source| AppError::io(&paths.config, source))
        {
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        journal.phase = "config_switched".to_string();
        if let Err(error) = write_durable(
            &journal_path,
            &serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                path: journal_path.clone(),
                source,
            })?,
        ) {
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        if let Err(error) = remove_path(&old_archive) {
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        make_tree_writable(&paths.bundle)?;
        if let Err(error) = fs::rename(&paths.bundle, &old_archive)
            .map_err(|source| AppError::io(&paths.bundle, source))
        {
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        let staged = paths
            .bundle
            .with_file_name(format!(".{}.app.upgrading", old.app_id));
        remove_path(&staged)?;
        if let Err(error) = copy_tree(&incoming_archive, &staged) {
            let _ = fs::rename(&old_archive, &paths.bundle);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        if let Err(error) =
            fs::rename(&staged, &paths.bundle).map_err(|source| AppError::io(&paths.bundle, source))
        {
            remove_path(&staged)?;
            let _ = fs::rename(&old_archive, &paths.bundle);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }
        if let Err(error) = make_tree_read_only(&paths.bundle) {
            remove_path(&paths.bundle)?;
            let _ = fs::rename(&old_archive, &paths.bundle);
            restore_config(&generated_config, &config_backup, had_config)?;
            write_marker(&incoming_archive)?;
            return Err(error);
        }

        let mut registry = match AppRegistry::load(&self.registry_path()) {
            Ok(registry) => registry,
            Err(error) => {
                remove_path(&paths.bundle)?;
                let _ = fs::rename(&old_archive, &paths.bundle);
                remove_generated_config(&paths.config)?;
                restore_config(&generated_config, &config_backup, had_config)?;
                write_marker(&incoming_archive)?;
                return Err(error);
            }
        };
        let current = match registry.apps.get_mut(&app_id) {
            Some(current) => current,
            None => {
                remove_path(&paths.bundle)?;
                let _ = fs::rename(&old_archive, &paths.bundle);
                remove_generated_config(&paths.config)?;
                restore_config(&generated_config, &config_backup, had_config)?;
                write_marker(&incoming_archive)?;
                return Err(AppError::UnknownApp {
                    app_id: app_id.clone(),
                });
            }
        };
        current.version = verified.manifest.version.clone();
        current.digest = incoming_digest;
        current.signature_status =
            verified_signature_status(verified.manifest.signature.as_ref(), &verified.executable)?;
        current.updated_at = now();
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            remove_path(&paths.bundle)?;
            let _ = fs::rename(&old_archive, &paths.bundle);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            return Err(error);
        }
        remove_path(&config_backup)?;
        remove_path(&journal_path)?;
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
        validate_transaction_roots(&self.root, &versions)?;
        if !versions.is_dir() {
            return Err(AppError::NoRollbackVersion {
                app_id: app_id.to_string(),
            });
        }
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&versions).map_err(|source| AppError::io(&versions, source))? {
            let entry = entry.map_err(|source| AppError::io(&versions, source))?;
            let path = entry.path();
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) if !metadata.file_type().is_symlink() && metadata.is_dir() => metadata,
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(AppError::io(&path, error)),
            };
            let _ = metadata;
            if path.extension().and_then(|ext| ext.to_str()) != Some("app")
                || artifact_exists(&path.with_extension("failed"))?
            {
                continue;
            }
            let Some(version) = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(str::to_string)
            else {
                continue;
            };
            if version == current.version {
                continue;
            }
            if let Ok(verified) =
                Bundle::open(&path).and_then(|bundle| bundle.verify(&self.host_arch))
            {
                if verified.manifest.id == app_id && verified.manifest.version == version {
                    candidates.push((version, path, verified));
                }
            }
        }
        let (previous_version, previous_path, previous_verified) = candidates
            .into_iter()
            .max_by(|left, right| compare_versions(&left.0, &right.0))
            .ok_or_else(|| AppError::NoRollbackVersion {
                app_id: app_id.to_string(),
            })?;
        let previous_digest = verified_bundle_digest(&previous_verified)?;
        let previous_signature_status = verified_signature_status(
            previous_verified.manifest.signature.as_ref(),
            &previous_verified.executable,
        )?;
        let paths = paths_for_record(&current);
        if current.enabled {
            authorize_enabled_capabilities(&self.root, &current, &previous_verified.manifest)?;
        }
        validate_mutable_paths(&self.root, &paths)?;
        let service_units = authorized_services(&previous_verified, &paths)?;
        let generated_config = paths.config.join(".generated");
        let staged_config = stage_service_config(&paths.config, app_id, &service_units)?;
        let config_backup = paths.config.join(".generated.previous");
        remove_path(&config_backup)?;
        let had_config = generated_config.exists();
        let current_archive = versions.join(format!("{}.app", current.version));
        let journal_path = self.version_journal_path(app_id);
        if let Some(parent) = journal_path.parent() {
            fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
        }
        let journal = VersionJournal {
            record: current.clone(),
            phase: "pre_mutation".to_string(),
            current_bundle: current.bundle_path.clone(),
            old_archive: current_archive.clone(),
            config_path: generated_config.clone(),
            config_backup: config_backup.clone(),
            config_had_previous: had_config,
        };
        let journal_bytes =
            serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                path: journal_path.clone(),
                source,
            })?;
        write_durable(&journal_path, &journal_bytes)?;
        if had_config {
            fs::rename(&generated_config, &config_backup)
                .map_err(|source| AppError::io(&paths.config, source))?;
        }
        if let Err(error) = fs::rename(&staged_config, &generated_config)
            .map_err(|source| AppError::io(&paths.config, source))
        {
            restore_config(&generated_config, &config_backup, had_config)?;
            remove_path(&journal_path)?;
            return Err(error);
        }
        remove_path(&current_archive)?;
        make_tree_writable(&current.bundle_path)?;
        fs::rename(&current.bundle_path, &current_archive)
            .map_err(|source| AppError::io(&current.bundle_path, source))?;
        let staged = current
            .bundle_path
            .with_file_name(format!(".{app_id}.app.rollback"));
        remove_path(&staged)?;
        if let Err(error) = copy_tree(&previous_path, &staged) {
            let _ = fs::rename(&current_archive, &current.bundle_path);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            return Err(error);
        }
        if let Err(error) = fs::rename(&staged, &current.bundle_path)
            .map_err(|source| AppError::io(&current.bundle_path, source))
        {
            remove_path(&staged)?;
            let _ = fs::rename(&current_archive, &current.bundle_path);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            return Err(error);
        }
        if let Err(error) = make_tree_read_only(&current.bundle_path) {
            remove_path(&current.bundle_path)?;
            let _ = fs::rename(&current_archive, &current.bundle_path);
            restore_config(&generated_config, &config_backup, had_config)?;
            return Err(error);
        }
        let mut registry = match AppRegistry::load(&self.registry_path()) {
            Ok(registry) => registry,
            Err(error) => {
                remove_path(&current.bundle_path)?;
                let _ = fs::rename(&current_archive, &current.bundle_path);
                return Err(error);
            }
        };
        let record = match registry.apps.get_mut(app_id) {
            Some(record) => record,
            None => {
                remove_path(&current.bundle_path)?;
                let _ = fs::rename(&current_archive, &current.bundle_path);
                return Err(AppError::UnknownApp {
                    app_id: app_id.to_string(),
                });
            }
        };
        record.version = previous_version.clone();
        record.digest = previous_digest;
        record.signature_status = previous_signature_status;
        record.updated_at = now();
        if let Err(error) = registry.save_atomic(&self.registry_path()) {
            remove_path(&current.bundle_path)?;
            let _ = fs::rename(&current_archive, &current.bundle_path);
            remove_generated_config(&paths.config)?;
            restore_config(&generated_config, &config_backup, had_config)?;
            return Err(error);
        }
        remove_path(&config_backup)?;
        remove_path(&journal_path)?;
        Ok(RollbackResult {
            app_id: app_id.to_string(),
            version: previous_version,
        })
    }

    fn load_registry(&self) -> Result<AppRegistry, AppError> {
        validate_transaction_roots(
            &self.root,
            &self.root.join("Applications/.rongos-transactions"),
        )?;
        let registry_path = self.registry_path();
        let mut registry = AppRegistry::load(&registry_path)?;
        if self.recover_registration_transactions(&mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        if self.recover_removal_transactions(&mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        if self.recover_version_transactions(&mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        if self.recover_install_transactions(&mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        Ok(registry)
    }

    fn recover_registration_transactions(
        &self,
        registry: &mut AppRegistry,
    ) -> Result<bool, AppError> {
        let directory = self.root.join("Applications/.rongos-transactions");
        if !directory.is_dir() {
            return Ok(false);
        }
        let mut changed = false;
        for entry in fs::read_dir(&directory).map_err(|source| AppError::io(&directory, source))? {
            let entry = entry.map_err(|source| AppError::io(&directory, source))?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_none_or(|name| !name.starts_with("register-") || !name.ends_with(".json"))
            {
                continue;
            }
            let bytes = fs::read(&path).map_err(|source| AppError::io(&path, source))?;
            let journal: RegisterJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: path.clone(),
                    source,
                })?;
            crate::manifest::validate_version(&journal.record.version)?;
            validate_transaction_roots(&self.root, &self.version_root(&journal.record.app_id))?;
            let expected_paths = AppPaths::for_id(&self.root, &journal.record.app_id)?;
            validate_journal_path(
                &self.root,
                "staged_bundle",
                &journal.staged_bundle,
                &expected_paths
                    .bundle
                    .with_file_name(format!(".{}.app.registering", journal.record.app_id)),
            )?;
            validate_journal_path(
                &self.root,
                "target_bundle",
                &journal.target_bundle,
                &expected_paths.bundle,
            )?;
            if registry.apps.contains_key(&journal.record.app_id) {
                registry.save_atomic(&self.registry_path())?;
                remove_path(&path)?;
                continue;
            }
            if artifact_exists(&journal.target_bundle)? {
                validate_recovery_artifact(&journal.target_bundle, true)?;
                let record = revalidate_registration_bundle(
                    &journal.target_bundle,
                    &journal.record,
                    &self.host_arch,
                )?;
                make_tree_read_only(&journal.target_bundle)?;
                registry.register(record)?;
                registry.save_atomic(&self.registry_path())?;
                remove_path(&path)?;
                changed = true;
            } else if artifact_exists(&journal.staged_bundle)? {
                validate_recovery_artifact(&journal.staged_bundle, true)?;
                fs::rename(&journal.staged_bundle, &journal.target_bundle)
                    .map_err(|source| AppError::io(&journal.target_bundle, source))?;
                validate_recovery_artifact(&journal.target_bundle, true)?;
                let record = revalidate_registration_bundle(
                    &journal.target_bundle,
                    &journal.record,
                    &self.host_arch,
                )?;
                make_tree_read_only(&journal.target_bundle)?;
                registry.register(record)?;
                registry.save_atomic(&self.registry_path())?;
                remove_path(&path)?;
                changed = true;
            } else {
                remove_path(&path)?;
            }
        }
        Ok(changed)
    }

    fn recover_removal_transactions(&self, registry: &mut AppRegistry) -> Result<bool, AppError> {
        let applications = self.root.join("Applications");
        if !applications.is_dir() {
            return Ok(false);
        }
        let mut recovered = false;
        for entry in
            fs::read_dir(&applications).map_err(|source| AppError::io(&applications, source))?
        {
            let entry = entry.map_err(|source| AppError::io(&applications, source))?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let Some(app_id) = name
                .strip_prefix('.')
                .and_then(|name| name.strip_suffix(".removing"))
            else {
                continue;
            };
            if AppPaths::for_id(&self.root, app_id).is_err() {
                continue;
            }
            let metadata =
                fs::symlink_metadata(&path).map_err(|source| AppError::io(&path, source))?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(AppError::InvalidField {
                    field: "removal_transaction".to_string(),
                    reason: "removal transaction must be a real directory".to_string(),
                });
            }
            let journal = path.join("record.json");
            if !artifact_exists(&journal)? {
                continue;
            }
            validate_recovery_artifact(&journal, false)?;
            let bytes = fs::read(&journal).map_err(|error| AppError::io(&journal, error))?;
            let journal_state: RemovalJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: journal.clone(),
                    source,
                })?;
            crate::manifest::validate_version(&journal_state.record.version)?;
            if journal_state.record.app_id != app_id {
                return Err(AppError::InvalidField {
                    field: "removal_transaction".to_string(),
                    reason: "journal App ID does not match transaction directory".to_string(),
                });
            }
            if !matches!(journal_state.phase.as_str(), "committed" | "pre_commit") {
                return Err(AppError::InvalidField {
                    field: "removal_transaction".into(),
                    reason: "unknown removal phase".into(),
                });
            }
            if journal_state.phase == "committed" {
                registry.apps.remove(app_id);
                registry.save_atomic(&self.registry_path())?;
                remove_path(&path)?;
                recovered = true;
                continue;
            }
            let record = journal_state.record;
            let expected_paths = AppPaths::for_id(&self.root, &record.app_id)?;
            for (field, actual, expected) in [
                ("bundle_path", &record.bundle_path, &expected_paths.bundle),
                ("data_path", &record.data_path, &expected_paths.data),
                ("config_path", &record.config_path, &expected_paths.config),
                ("cache_path", &record.cache_path, &expected_paths.cache),
                ("log_path", &record.log_path, &expected_paths.log),
                (
                    "runtime_path",
                    &record.runtime_path,
                    &expected_paths.runtime,
                ),
            ] {
                validate_journal_path(&self.root, field, actual, expected)?;
            }
            validate_journal_path(
                &self.root,
                "removal_transaction",
                &path,
                &self
                    .root
                    .join("Applications")
                    .join(format!(".{}.removing", record.app_id)),
            )?;
            let registry_has_record = registry.apps.contains_key(app_id);
            if !registry_has_record {
                registry.register(record.clone())?;
                registry.save_atomic(&self.registry_path())?;
            }
            // A crash can leave record.json one rename behind. The actual leaves
            // are authoritative, including when moved is empty or absent.
            let mut moved = Vec::new();
            for (name, original) in [
                ("bundle", expected_paths.bundle),
                ("config", expected_paths.config),
                ("cache", expected_paths.cache),
                ("log", expected_paths.log),
                ("runtime", expected_paths.runtime),
            ] {
                let staged = path.join(name);
                if artifact_exists(&staged)? {
                    validate_recovery_artifact(&staged, true)?;
                    moved.push((original, staged));
                }
            }
            restore_moved(&moved)?;
            if artifact_exists(&record.bundle_path)? {
                validate_recovery_artifact(&record.bundle_path, true)?;
                make_tree_read_only(&record.bundle_path)?;
            }
            // Never recursively discard a pre-commit transaction. Confirm it
            // contains no remaining artifacts before consuming the journal.
            for entry in fs::read_dir(&path).map_err(|error| AppError::io(&path, error))? {
                let entry = entry.map_err(|error| AppError::io(&path, error))?;
                if entry.path() == journal {
                    continue;
                }
                let name = entry.file_name();
                let temp = name
                    .to_str()
                    .and_then(|name| name.strip_prefix(".record.json.tmp-"))
                    .and_then(|suffix| suffix.split_once('-'))
                    .is_some_and(|(pid, seq)| {
                        pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok()
                    });
                if temp
                    && entry
                        .file_type()
                        .map_err(|error| AppError::io(entry.path(), error))?
                        .is_file()
                {
                    fs::remove_file(entry.path())
                        .map_err(|error| AppError::io(entry.path(), error))?;
                } else {
                    return Err(AppError::InvalidField {
                        field: "removal_transaction".into(),
                        reason: "unrestored transaction artifact".into(),
                    });
                }
            }
            fs::remove_file(&journal).map_err(|error| AppError::io(&journal, error))?;
            fs::remove_dir(&path).map_err(|error| AppError::io(&path, error))?;
            recovered = true;
        }
        Ok(recovered)
    }

    fn recover_install_transactions(&self, registry: &mut AppRegistry) -> Result<bool, AppError> {
        let directory = self.root.join("Applications/.rongos-transactions");
        if !directory.is_dir() {
            return Ok(false);
        }
        let mut changed = false;
        for entry in fs::read_dir(&directory).map_err(|source| AppError::io(&directory, source))? {
            let entry = entry.map_err(|source| AppError::io(&directory, source))?;
            let path = entry.path();
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_none_or(|name| !name.starts_with("install-") || !name.ends_with(".json"))
            {
                continue;
            }
            validate_recovery_artifact(&path, false)?;
            let bytes = fs::read(&path).map_err(|source| AppError::io(&path, source))?;
            let mut journal: InstallJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: path.clone(),
                    source,
                })?;
            crate::manifest::validate_version(&journal.record.version)?;
            let expected_paths = AppPaths::for_id(&self.root, &journal.record.app_id)?;
            validate_transaction_roots(&self.root, &self.version_root(&journal.record.app_id))?;
            validate_journal_path(
                &self.root,
                "install_journal",
                &path,
                &directory.join(format!("install-{}.json", journal.record.app_id)),
            )?;
            validate_journal_path(
                &self.root,
                "config_path",
                &journal.config_path,
                &expected_paths.config.join(".generated"),
            )?;
            validate_journal_path(
                &self.root,
                "config_backup",
                &journal.config_backup,
                &expected_paths.config.join(".generated.previous"),
            )?;
            if !matches!(
                journal.phase.as_str(),
                "prepared" | "backup_created" | "config_switched" | "restoring"
            ) {
                return Err(AppError::InvalidField {
                    field: "install_journal".into(),
                    reason: "unknown install phase".into(),
                });
            }
            let current =
                registry
                    .apps
                    .get(&journal.record.app_id)
                    .ok_or_else(|| AppError::UnknownApp {
                        app_id: journal.record.app_id.clone(),
                    })?;
            if current == &journal.record {
                journal.undo(&self.root, &expected_paths, &path)?;
            } else if current.service_state == "installed"
                && current.version == journal.record.version
                && current.digest == journal.record.digest
            {
                if artifact_exists(&journal.config_backup)? {
                    validate_recovery_artifact(&journal.config_backup, true)?;
                    remove_path(&journal.config_backup)?;
                }
            } else {
                return Err(AppError::InvalidField {
                    field: "install_journal".into(),
                    reason: "registry changed during install".into(),
                });
            }
            remove_path(&expected_paths.config.join(".generated.staging"))?;
            remove_path(&path)?;
            changed = true;
        }
        Ok(changed)
    }

    fn version_root(&self, app_id: &str) -> PathBuf {
        self.root.join("Applications/.rongos-versions").join(app_id)
    }

    fn version_journal_path(&self, app_id: &str) -> PathBuf {
        self.root
            .join("Applications/.rongos-transactions")
            .join(format!("version-{app_id}.json"))
    }

    fn recover_version_transactions(&self, registry: &mut AppRegistry) -> Result<bool, AppError> {
        let directory = self.root.join("Applications/.rongos-transactions");
        if !directory.is_dir() {
            return Ok(false);
        }
        let mut changed = false;
        for entry in fs::read_dir(&directory).map_err(|source| AppError::io(&directory, source))? {
            let entry = entry.map_err(|source| AppError::io(&directory, source))?;
            let journal_path = entry.path();
            if journal_path
                .file_name()
                .and_then(|name| name.to_str())
                .is_none_or(|name| !name.starts_with("version-") || !name.ends_with(".json"))
            {
                continue;
            }
            let bytes =
                fs::read(&journal_path).map_err(|source| AppError::io(&journal_path, source))?;
            let journal: VersionJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: journal_path.clone(),
                    source,
                })?;
            crate::manifest::validate_version(&journal.record.version)?;
            validate_transaction_roots(&self.root, &self.version_root(&journal.record.app_id))?;
            let expected_paths = AppPaths::for_id(&self.root, &journal.record.app_id)?;
            let expected_archive = self
                .version_root(&journal.record.app_id)
                .join(format!("{}.app", journal.record.version));
            validate_journal_path(
                &self.root,
                "current_bundle",
                &journal.current_bundle,
                &expected_paths.bundle,
            )?;
            validate_journal_path(
                &self.root,
                "old_archive",
                &journal.old_archive,
                &expected_archive,
            )?;
            validate_journal_path(
                &self.root,
                "config_path",
                &journal.config_path,
                &expected_paths.config.join(".generated"),
            )?;
            validate_journal_path(
                &self.root,
                "config_backup",
                &journal.config_backup,
                &expected_paths.config.join(".generated.previous"),
            )?;
            let app_id = journal.record.app_id.as_str();
            let current_version = registry
                .apps
                .get(app_id)
                .map(|record| record.version.as_str());
            if current_version == Some(journal.record.version.as_str()) {
                if artifact_exists(&journal.old_archive)? {
                    validate_recovery_artifact(&journal.old_archive, true)?;
                }
                if artifact_exists(&journal.current_bundle)? {
                    validate_recovery_artifact(&journal.current_bundle, true)?;
                }
                if artifact_exists(&journal.config_backup)? {
                    validate_recovery_artifact(&journal.config_backup, true)?;
                }
                if !artifact_exists(&journal.old_archive)? {
                    if artifact_exists(&journal.config_backup)? {
                        if artifact_exists(&journal.config_path)? {
                            remove_path(&journal.config_path)?;
                        }
                        fs::rename(&journal.config_backup, &journal.config_path)
                            .map_err(|source| AppError::io(&journal.config_path, source))?;
                    } else if !journal.config_had_previous && artifact_exists(&journal.config_path)?
                    {
                        remove_path(&journal.config_path)?;
                    }
                    registry.save_atomic(&self.registry_path())?;
                    remove_path(&journal_path)?;
                    changed = true;
                    continue;
                }
                if journal.config_backup != PathBuf::new()
                    && artifact_exists(&journal.config_backup)?
                {
                    if artifact_exists(&journal.config_path)? {
                        remove_path(&journal.config_path)?;
                    }
                    fs::rename(&journal.config_backup, &journal.config_path)
                        .map_err(|source| AppError::io(&journal.config_path, source))?;
                } else if !journal.config_had_previous && artifact_exists(&journal.config_path)? {
                    remove_path(&journal.config_path)?;
                }
                if artifact_exists(&journal.current_bundle)? {
                    remove_path(&journal.current_bundle)?;
                }
                fs::rename(&journal.old_archive, &journal.current_bundle)
                    .map_err(|source| AppError::io(&journal.current_bundle, source))?;
                if !registry.apps.contains_key(app_id) {
                    registry.register(journal.record.clone())?;
                }
                registry.save_atomic(&self.registry_path())?;
                changed = true;
            }
            remove_path(&journal_path)?;
        }
        Ok(changed)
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

fn validate_declared_capabilities(manifest: &crate::manifest::AppManifest) -> Result<(), AppError> {
    for grant in &manifest.capabilities {
        CapabilityName::parse(grant.name.as_str())?;
    }
    Ok(())
}

fn authorize_enabled_capabilities(
    root: &Path,
    record: &AppRecord,
    manifest: &crate::manifest::AppManifest,
) -> Result<(), AppError> {
    let policy = CapabilityPolicy::from_manifest(manifest)?;
    let approvals = load_approvals(root, &record.app_id)?;
    for grant in &manifest.capabilities {
        let context = match grant.authorization {
            CapabilityAuthorization::Automatic => {
                if !approvals.contains(grant.name.as_str()) {
                    return Err(AppError::CapabilityApprovalRequired {
                        capability: grant.name.to_string(),
                        level: "automatic".to_string(),
                    });
                }
                ApprovalContext::automatic_approved()
            }
            CapabilityAuthorization::AdminApproval => {
                if !approvals.contains(grant.name.as_str()) {
                    return Err(AppError::CapabilityApprovalRequired {
                        capability: grant.name.to_string(),
                        level: "admin_approval".to_string(),
                    });
                }
                ApprovalContext::admin_approved()
            }
            CapabilityAuthorization::GatewayOnly => {
                if !approvals.contains(grant.name.as_str()) {
                    return Err(AppError::CapabilityApprovalRequired {
                        capability: grant.name.to_string(),
                        level: "gateway_only".to_string(),
                    });
                }
                ApprovalContext::via_gateway()
            }
            CapabilityAuthorization::ReadOnly => ApprovalContext::default(),
            CapabilityAuthorization::UserConfirmation | CapabilityAuthorization::SandboxOnly => {
                return Err(AppError::CapabilityApprovalRequired {
                    capability: grant.name.to_string(),
                    level: format!("{:?}", grant.authorization).to_ascii_lowercase(),
                });
            }
            CapabilityAuthorization::Required
            | CapabilityAuthorization::Optional
            | CapabilityAuthorization::Prompt => {
                return Err(AppError::UnknownCapabilityAuthorization {
                    level: format!("{:?}", grant.authorization),
                });
            }
        };
        policy.authorize(grant.name.as_str(), context)?;
    }
    Ok(())
}

fn load_approvals(
    root: &Path,
    app_id: &str,
) -> Result<std::collections::BTreeSet<String>, AppError> {
    let path = root
        .join("etc/rongos/app-approvals")
        .join(format!("{app_id}.json"));
    validate_real_path_ancestors(root, &path)?;
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            return Err(AppError::InvalidField {
                field: "approval_path".to_string(),
                reason: "approval record must be a regular non-symlink file".to_string(),
            });
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(error) => return Err(AppError::io(&path, error)),
    }
    match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|source| AppError::RegistryParse { path, source }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Default::default()),
        Err(error) => Err(AppError::io(&path, error)),
    }
}

fn authorized_services(
    bundle: &VerifiedBundle,
    paths: &AppPaths,
) -> Result<Vec<(String, String)>, AppError> {
    validate_declared_capabilities(&bundle.manifest)?;
    let identities: std::collections::BTreeSet<_> = bundle
        .manifest
        .services
        .iter()
        .map(|service| {
            service
                .properties
                .get("user")
                .or_else(|| service.properties.get("User"))
                .and_then(|value| value.as_string())
                .unwrap_or("rongos-agent")
                .to_string()
        })
        .collect();
    if identities.len() > 1 {
        return Err(AppError::InvalidField {
            field: "RongOSServices.User".to_string(),
            reason: "multiple service identities require per-service data roots".to_string(),
        });
    }
    bundle
        .manifest
        .services
        .iter()
        .map(|service| {
            Ok((
                service.name.clone(),
                ServiceUnit::render_for_bundle(&bundle.manifest, service, paths, &bundle.root)?,
            ))
        })
        .collect()
}

fn stage_service_config(
    config_path: &Path,
    _app_id: &str,
    units: &[(String, String)],
) -> Result<PathBuf, AppError> {
    fs::create_dir_all(config_path).map_err(|source| AppError::io(config_path, source))?;
    let staged = config_path.join(".generated.staging");
    remove_path(&staged)?;
    fs::create_dir_all(&staged).map_err(|source| AppError::io(&staged, source))?;
    for (name, unit) in units {
        let path = staged.join(format!("{name}.service"));
        if let Err(error) = fs::write(&path, unit).map_err(|source| AppError::io(&path, source)) {
            remove_path(&staged)?;
            return Err(error);
        }
    }
    Ok(staged)
}

fn restore_config(config: &Path, backup: &Path, had_config: bool) -> Result<(), AppError> {
    if had_config && artifact_exists(config)? && !artifact_exists(backup)? {
        return Ok(());
    }
    if had_config {
        if artifact_exists(config)? {
            remove_path(config)?;
        }
        fs::rename(backup, config).map_err(|source| AppError::io(config, source))?;
    } else if artifact_exists(config)? {
        remove_path(config)?;
    }
    Ok(())
}

fn health_check_at(
    root: &Path,
    manifest: &crate::manifest::AppManifest,
    log_dir: &Path,
    version: &str,
    host_arch: &str,
) -> Result<bool, AppError> {
    let Some(check) = manifest.health_check.as_deref() else {
        return Ok(true);
    };
    let normalized = check.trim().to_ascii_lowercase();
    let diagnostics = log_dir.join(format!("health-{version}.log"));
    match normalized.as_str() {
        "bundle_integrity" => {
            let bundle = Bundle::open(root)?;
            bundle.verify(host_arch)?;
            write_health_diagnostics(&diagnostics, Some(0), "", "bundle integrity verified")?;
            Ok(true)
        }
        "service_declared" => {
            if manifest.services.is_empty() {
                write_health_diagnostics(&diagnostics, Some(1), "", "no declared service")?;
                Ok(false)
            } else {
                write_health_diagnostics(&diagnostics, Some(0), "", "declared services verified")?;
                Ok(true)
            }
        }
        _ => Err(AppError::UnsupportedHealthCheck {
            check: check.to_string(),
        }),
    }
}

fn write_health_diagnostics(
    path: &Path,
    status: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<(), AppError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| AppError::io(parent, source))?;
    }
    let contents = format!(
        "exit_status={}\nstdout={}\nstderr={}\n",
        status.map_or_else(|| "terminated".to_string(), |code| code.to_string()),
        stdout,
        stderr
    );
    fs::write(path, contents.as_bytes()).map_err(|source| AppError::io(path, source))
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let sequence = NEXT_JOURNAL_ID.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("journal"),
        std::process::id(),
        sequence
    ));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temp)
            .map_err(|source| AppError::io(&temp, source))?;
        file.write_all(bytes)
            .map_err(|source| AppError::io(&temp, source))?;
        file.sync_all()
            .map_err(|source| AppError::io(&temp, source))?;
        fs::rename(&temp, path).map_err(|source| AppError::io(path, source))?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            fs::File::open(parent)
                .and_then(|dir| dir.sync_all())
                .map_err(|e| AppError::io(parent, e))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_marker(bundle: &Path) -> Result<(), AppError> {
    let marker = bundle.with_extension("failed");
    fs::write(&marker, b"failed health check").map_err(|source| AppError::io(marker, source))
}

fn validate_mutable_paths(root: &Path, paths: &AppPaths) -> Result<(), AppError> {
    for (field, path) in [("root", root)] {
        validate_existing_directory(field, path)?;
    }
    for (field, path) in [
        ("bundle_path", &paths.bundle),
        ("data_path", &paths.data),
        ("config_path", &paths.config),
        ("cache_path", &paths.cache),
        ("log_path", &paths.log),
        ("runtime_path", &paths.runtime),
    ] {
        let mut ancestor = path.parent();
        while let Some(directory) = ancestor {
            if directory == root {
                break;
            }
            validate_existing_directory(field, directory)?;
            ancestor = directory.parent();
        }
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(AppError::InvalidField {
                        field: field.to_string(),
                        reason: "mutable application path must be a directory".to_string(),
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(AppError::io(path, error)),
        }
    }
    Ok(())
}

fn validate_journal_path(
    root: &Path,
    field: &str,
    actual: &Path,
    expected: &Path,
) -> Result<(), AppError> {
    validate_real_path_ancestors(root, actual)?;
    validate_real_path_ancestors(root, expected)?;
    if actual != expected {
        return Err(AppError::InvalidField {
            field: field.to_string(),
            reason: format!(
                "journal path {:?} does not match expected {:?}",
                actual, expected
            ),
        });
    }
    Ok(())
}

fn validate_real_path_ancestors(root: &Path, path: &Path) -> Result<(), AppError> {
    let mut current = path.parent();
    while let Some(directory) = current {
        match fs::symlink_metadata(directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(AppError::InvalidField {
                    field: "journal_path".to_string(),
                    reason: "journal path must have real directory ancestors".to_string(),
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(AppError::io(directory, error)),
        }
        if directory == root {
            break;
        }
        current = directory.parent();
    }
    Ok(())
}

fn validate_transaction_roots(root: &Path, versions: &Path) -> Result<(), AppError> {
    for path in [
        root.join("Applications"),
        root.join("Applications/.rongos-transactions"),
        versions.to_path_buf(),
    ] {
        let mut current = Some(path.as_path());
        while let Some(directory) = current {
            match fs::symlink_metadata(directory) {
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    return Err(AppError::InvalidField {
                        field: "transaction_root".to_string(),
                        reason: "transaction path must contain only real directories".to_string(),
                    });
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(AppError::io(directory, error)),
            }
            if directory == root {
                break;
            }
            current = directory.parent();
        }
    }
    Ok(())
}

fn validate_existing_directory(field: &str, path: &Path) -> Result<(), AppError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(AppError::InvalidField {
                field: field.to_string(),
                reason: "application path ancestor must be a real directory".to_string(),
            })
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(AppError::io(path, error)),
    }
}

fn create_directories(paths: &[PathBuf]) -> Result<Vec<PathBuf>, AppError> {
    let mut created = Vec::new();
    for path in paths {
        if !path.exists() {
            if let Err(error) =
                fs::create_dir_all(path).map_err(|source| AppError::io(path, source))
            {
                cleanup_new_directories(&created);
                return Err(error);
            }
            created.push(path.clone());
        }
    }
    Ok(created)
}

fn cleanup_new_directories(paths: &[PathBuf]) {
    for path in paths {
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
    } else if metadata.is_file() {
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|error| AppError::io(parent, error))?;
        }
        fs::copy(source, destination).map_err(|error| AppError::io(destination, error))?;
    } else {
        return Err(AppError::InvalidField {
            field: "bundle".to_string(),
            reason: "Bundle contains a non-regular special file".to_string(),
        });
    }
    Ok(())
}

fn restore_moved(moved: &[(PathBuf, PathBuf)]) -> Result<(), AppError> {
    for (source, destination) in moved.iter().rev() {
        let destination_exists = artifact_exists(destination)?;
        if !destination_exists {
            return Err(AppError::InvalidField {
                field: "removal_transaction".to_string(),
                reason: format!("recovery destination {:?} is absent", destination),
            });
        }
        validate_recovery_artifact(destination, true)?;
        if artifact_exists(source)? {
            return Err(AppError::InvalidField {
                field: "removal_transaction".to_string(),
                reason: format!(
                    "cannot restore {:?} because the original path exists",
                    source
                ),
            });
        }
        fs::rename(destination, source).map_err(|error| AppError::io(source, error))?;
    }
    Ok(())
}

fn prepare_mutable_directories(
    paths: &[PathBuf],
    manifest: &crate::manifest::AppManifest,
) -> Result<(), AppError> {
    for path in paths {
        let metadata = fs::symlink_metadata(path).map_err(|source| AppError::io(path, source))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AppError::InvalidField {
                field: "mutable_path".to_string(),
                reason: "mutable application path must be a real directory".to_string(),
            });
        }
        let mut permissions = metadata.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            permissions.set_mode(0o700);
        }
        #[cfg(not(unix))]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions).map_err(|source| AppError::io(path, source))?;
    }
    let service_user = manifest.services.first().and_then(|service| {
        service
            .properties
            .get("user")
            .or_else(|| service.properties.get("User"))
            .and_then(|value| value.as_string())
    });
    let service_user =
        service_user.or_else(|| (!manifest.services.is_empty()).then_some("rongos-agent"));
    if let Some(user) = service_user {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            let user = CString::new(user).map_err(|_| AppError::InvalidField {
                field: "service.user".to_string(),
                reason: "service account contains a NUL byte".to_string(),
            })?;
            let passwd = unsafe { libc::getpwnam(user.as_ptr()) };
            if passwd.is_null() {
                return Err(AppError::InvalidField {
                    field: "service.user".to_string(),
                    reason: "service account is not provisioned".to_string(),
                });
            }
            let uid = unsafe { (*passwd).pw_uid };
            let gid = unsafe { (*passwd).pw_gid };
            for path in paths {
                let bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                    AppError::InvalidField {
                        field: "mutable_path".to_string(),
                        reason: "path contains a NUL byte".to_string(),
                    }
                })?;
                if unsafe { libc::chown(bytes.as_ptr(), uid, gid) } != 0 {
                    return Err(AppError::io(path, std::io::Error::last_os_error()));
                }
            }
        }
    }
    Ok(())
}

fn make_tree_writable(root: &Path) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| AppError::io(root, source))?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::UnsafePath {
            field: "Bundle".to_string(),
            path: root.to_string_lossy().into_owned(),
        });
    }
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
    #[cfg(not(unix))]
    permissions.set_readonly(false);
    fs::set_permissions(root, permissions).map_err(|source| AppError::io(root, source))?;
    if metadata.is_dir() {
        for entry in fs::read_dir(root).map_err(|source| AppError::io(root, source))? {
            make_tree_writable(&entry.map_err(|source| AppError::io(root, source))?.path())?;
        }
    }
    Ok(())
}

// Source Bundles may be writable. Installed copies must retain normalized modes.
fn verify_installed_modes(path: &Path) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| AppError::io(path, error))?;
    #[cfg(unix)]
    let valid = {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o7777;
        (metadata.is_dir() && mode == 0o555)
            || (metadata.is_file() && matches!(mode, 0o444 | 0o555))
    };
    #[cfg(not(unix))]
    let valid = (metadata.is_dir() || metadata.is_file()) && metadata.permissions().readonly();
    if !valid {
        return Err(AppError::InvalidField {
            field: "bundle_mode".into(),
            reason: "installed Bundle has unexpected permissions or file type".into(),
        });
    }
    if metadata.is_dir() {
        for entry in fs::read_dir(path).map_err(|error| AppError::io(path, error))? {
            verify_installed_modes(&entry.map_err(|error| AppError::io(path, error))?.path())?;
        }
    }
    Ok(())
}

fn make_tree_read_only(root: &Path) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| AppError::io(root, source))?;
    if metadata.file_type().is_symlink() {
        return Err(AppError::UnsafePath {
            field: "Bundle".to_string(),
            path: root.to_string_lossy().into_owned(),
        });
    }
    let mut permissions = metadata.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if metadata.is_dir() {
            0o555
        } else if permissions.mode() & 0o111 != 0 {
            0o555
        } else {
            0o444
        });
    }
    #[cfg(not(unix))]
    permissions.set_readonly(true);
    fs::set_permissions(root, permissions).map_err(|source| AppError::io(root, source))?;
    if metadata.is_dir() {
        for entry in fs::read_dir(root).map_err(|source| AppError::io(root, source))? {
            make_tree_read_only(&entry.map_err(|source| AppError::io(root, source))?.path())?;
        }
    }
    Ok(())
}

fn revalidate_registration_bundle(
    path: &Path,
    journal_record: &AppRecord,
    host_arch: &str,
) -> Result<AppRecord, AppError> {
    let verified = Bundle::open(path)?.verify(host_arch)?;
    let digest = verified_bundle_digest(&verified)?;
    let signature_status =
        verified_signature_status(verified.manifest.signature.as_ref(), &verified.executable)?;
    if verified.manifest.id != journal_record.app_id
        || verified.manifest.version != journal_record.version
        || !architecture_matches(
            &verified.manifest.architectures,
            &journal_record.architecture,
        )
        || digest != journal_record.digest
        || signature_status != journal_record.signature_status
    {
        return Err(AppError::InvalidField {
            field: "registration_journal".to_string(),
            reason: "recovered Bundle does not match journal metadata".to_string(),
        });
    }
    Ok(journal_record.clone())
}

fn artifact_exists(path: &Path) -> Result<bool, AppError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(AppError::io(path, error)),
    }
}

fn validate_recovery_artifact(path: &Path, directory: bool) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| AppError::io(path, source))?;
    if metadata.file_type().is_symlink()
        || (directory && !metadata.is_dir())
        || (!directory && !metadata.is_file())
    {
        return Err(AppError::InvalidField {
            field: "recovery_artifact".to_string(),
            reason: format!("recovery artifact {:?} has an unsafe type", path),
        });
    }
    let resolved = fs::canonicalize(path).map_err(|source| AppError::io(path, source))?;
    let mut root = path;
    while let Some(parent) = root.parent() {
        root = parent;
        if root.file_name().and_then(|name| name.to_str()) == Some("Applications") {
            let resolved_root =
                fs::canonicalize(root).map_err(|source| AppError::io(root, source))?;
            if !resolved.starts_with(&resolved_root) {
                return Err(AppError::UnsafePath {
                    field: "recovery_artifact".to_string(),
                    path: path.to_string_lossy().into_owned(),
                });
            }
            break;
        }
    }
    Ok(())
}

fn remove_generated_config(config: &Path) -> Result<(), AppError> {
    remove_path(&config.join(".generated"))
}

fn remove_path(path: &Path) -> Result<(), AppError> {
    if !artifact_exists(path)? {
        return Ok(());
    }
    let result = if path.is_dir() {
        make_tree_writable(path)?;
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    result.map_err(|source| AppError::io(path, source))
}

fn verified_signature_status(
    signature: Option<&String>,
    executable: &Path,
) -> Result<String, AppError> {
    let _ = executable;
    if signature.is_some() {
        Err(AppError::InvalidSignature)
    } else {
        Ok("unsigned".to_string())
    }
}

fn verified_bundle_digest(bundle: &VerifiedBundle) -> Result<String, AppError> {
    Bundle::open(&bundle.root)?.content_digest()
}

#[allow(dead_code)]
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

fn compare_versions(left: &str, right: &str) -> std::cmp::Ordering {
    let left_parts: Vec<u64> = left
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect();
    let right_parts: Vec<u64> = right
        .split('.')
        .map(|part| part.parse().unwrap_or(0))
        .collect();
    left_parts.cmp(&right_parts)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn host_architecture() -> String {
    normalize_architecture(std::env::consts::ARCH).to_owned()
}
