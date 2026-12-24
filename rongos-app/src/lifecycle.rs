use crate::bundle::{architecture_matches, normalize_architecture, Bundle, VerifiedBundle};
use crate::capability::{
    ApprovalContext, CapabilityAuthorization, CapabilityName, CapabilityPolicy,
};
use crate::error::AppError;
use crate::paths::AppPaths;
use crate::registry::{AppRecord, AppRegistry};
use crate::service::ServiceUnit;
use serde::{Deserialize, Serialize};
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
    #[serde(default)]
    local_staging: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VersionJournal {
    record: AppRecord,
    #[serde(default = "default_version_phase")]
    phase: String,
    current_bundle: PathBuf,
    old_archive: PathBuf,
    // Only upgrades publish a new archive. Rollback reuses an already committed one.
    #[serde(default)]
    incoming_archive: Option<PathBuf>,
    #[serde(default)]
    incoming_archive_preexisting: bool,
    config_path: PathBuf,
    config_backup: PathBuf,
    config_had_previous: bool,
    // Older transactions did not change directory ownership.
    #[serde(default)]
    original_metadata: Option<std::collections::BTreeMap<String, DirectoryMetadata>>,
}

impl VersionJournal {
    fn persist(&mut self, path: &Path, phase: &str) -> Result<(), AppError> {
        self.phase = phase.into();
        let bytes = serde_json::to_vec(self).map_err(|source| AppError::RegistrySerialize {
            path: path.into(),
            source,
        })?;
        write_durable(path, &bytes)
    }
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
    // Only manager-defined keys are persisted, never arbitrary deletion paths.
    #[serde(default)]
    created_paths: std::collections::BTreeSet<String>,
    #[serde(default)]
    created_metadata: std::collections::BTreeMap<String, DirectoryMetadata>,
    #[serde(default)]
    create_environment: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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

fn version_directory_snapshot(
    paths: &AppPaths,
) -> Result<std::collections::BTreeMap<String, DirectoryMetadata>, AppError> {
    mutable_directories(paths)
        .into_iter()
        .filter(|(key, _)| !matches!(*key, "config" | "runtime"))
        .map(|(key, path)| Ok((key.to_owned(), DirectoryMetadata::capture(path)?)))
        .collect()
}

// Derive journal keys from the managed layout, never deletion paths from the
// journal. Sorted paths place each ancestor before its children.
fn install_directories<'a>(root: &Path, paths: &'a AppPaths) -> Vec<(String, &'a Path)> {
    let mut directories = std::collections::BTreeMap::new();
    for (key, leaf) in mutable_directories(paths) {
        for parent in leaf.ancestors().skip(1).take_while(|p| *p != root) {
            let relative = parent
                .strip_prefix(root)
                .expect("managed ancestor inside root");
            directories.insert(parent, format!("parent:{}", relative.display()));
        }
        directories.insert(leaf, key.to_owned());
    }
    directories
        .into_iter()
        .map(|(path, key)| (key, path))
        .collect()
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

    // Preserve the inode, but derive committed permissions from trusted account
    // policy. The journal's original owner and mode are exclusively for undo.
    #[cfg(unix)]
    fn installed(
        &self,
        key: &str,
        service: (u32, u32),
        manager: (u32, u32),
    ) -> Result<Self, AppError> {
        let (uid, gid) = match key {
            "data" | "cache" | "log" | "runtime" => service,
            "config" if self.uid == manager.0 => manager,
            "config" => return Err(config_error("config directory is not manager-owned")),
            _ => return Err(config_error("unknown application directory")),
        };
        Ok(Self {
            uid,
            gid,
            mode: 0o700,
            dev: self.dev,
            ino: self.ino,
        })
    }

    fn restore(&self, path: &Path) -> Result<(), AppError> {
        #[cfg(unix)]
        {
            self.restore_with_sync(path, fs::File::sync_all)
        }
        #[cfg(not(unix))]
        {
            let mut permissions = fs::symlink_metadata(path)
                .map_err(|e| AppError::io(path, e))?
                .permissions();
            permissions.set_readonly(self.readonly);
            fs::set_permissions(path, permissions).map_err(|e| AppError::io(path, e))
        }
    }

    #[cfg(unix)]
    fn restore_with_sync(
        &self,
        path: &Path,
        sync: impl FnOnce(&fs::File) -> std::io::Result<()>,
    ) -> Result<(), AppError> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| AppError::io(path, e))?;
        let metadata = dir.metadata().map_err(|e| AppError::io(path, e))?;
        if self.dev != metadata.dev() as u64 || self.ino != metadata.ino() || self.mode > 0o7777 {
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
        // A retry must also sync if a previous chmod succeeded but its sync failed.
        sync(&dir).map_err(|e| AppError::io(path, e))?;
        // The descriptor alone cannot detect a replacement at the managed path.
        if Self::capture(path)? != *self {
            return Err(AppError::InvalidField {
                field: "mutable_path".into(),
                reason: "directory identity, owner or mode did not persist".into(),
            });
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

    fn create_missing(
        &mut self,
        root: &Path,
        paths: &AppPaths,
        journal_path: &Path,
    ) -> Result<(), AppError> {
        for (key, path) in install_directories(root, paths) {
            if !self.created_paths.contains(&key) {
                continue;
            }
            let result = if key.starts_with("parent:") {
                fs::create_dir(path).map_err(|e| AppError::io(path, e))
            } else {
                create_private_directory(path)
            };
            if let Err(error) = result {
                self.created_paths.remove(&key);
                return Err(error);
            }
            self.created_metadata
                .insert(key, DirectoryMetadata::capture(path)?);
            self.persist(journal_path, "prepared")?;
            sync_directory(path)?;
            sync_directory(path.parent().expect("managed directory has a parent"))?;
        }
        Ok(())
    }

    fn undo(&mut self, root: &Path, paths: &AppPaths, journal_path: &Path) -> Result<(), AppError> {
        validate_mutable_paths(root, paths)?;
        for (key, path) in install_directories(root, paths) {
            if !self.created_paths.contains(&key) {
                continue;
            }
            if self.original_metadata.contains_key(&key) {
                return Err(AppError::InvalidField {
                    field: "install_journal".into(),
                    reason: "conflicting original and created directories".into(),
                });
            }
            #[cfg(unix)]
            if let Some(saved) = self.created_metadata.get(&key) {
                if artifact_exists(path)? {
                    let found = DirectoryMetadata::capture(path)?;
                    if (saved.dev, saved.ino) != (found.dev, found.ino) {
                        if path.starts_with(root.join("run")) {
                            self.created_paths.remove(&key);
                            continue;
                        }
                        return Err(AppError::InvalidField {
                            field: "install_journal".into(),
                            reason: "created directory has been replaced".into(),
                        });
                    }
                }
            }
        }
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
        remove_path(&paths.config.join(".generated.staging"))?;
        if self.create_environment {
            let env = paths.config.join("service.env");
            if artifact_exists(&env)? {
                let metadata = manager_file(&env)?;
                if metadata.len() == 0 {
                    remove_durable(&env)?;
                }
            }
        }
        // Derive all targets locally. A journal key is never interpreted as a path.
        for (key, path) in mutable_directories(paths) {
            if let Some(saved) = self.original_metadata.get(key) {
                if key == "runtime" {
                    if !artifact_exists(path)? {
                        continue;
                    }
                    #[cfg(unix)]
                    {
                        let found = DirectoryMetadata::capture(path)?;
                        if (found.dev, found.ino) != (saved.dev, saved.ino) {
                            continue;
                        }
                    }
                }
                saved.restore(path)?;
            }
        }
        // Never recurse into user files or remove a now-shared ancestor.
        for (key, path) in install_directories(root, paths).into_iter().rev() {
            if self.created_paths.contains(&key) && artifact_exists(path)? {
                match fs::remove_dir(path) {
                    Ok(()) => {
                        sync_directory(path.parent().expect("managed directory has a parent"))?
                    }
                    Err(e)
                        if (key.starts_with("parent:") || key == "runtime")
                            && e.kind() == std::io::ErrorKind::DirectoryNotEmpty =>
                    {
                        continue
                    }
                    Err(e) => return Err(AppError::io(path, e)),
                }
            }
        }
        Ok(())
    }
}

// The registry is shared by all apps and replaced by rename. Lock a stable
// sibling namespace first, then the App ID. Never unlink live lock files.
struct Transaction {
    directory: PathBuf,
    app: Option<(String, fs::File)>,
    _registry: fs::File,
}

impl Transaction {
    fn begin(root: &Path, app_id: Option<&str>) -> Result<Self, AppError> {
        if let Some(id) = app_id {
            crate::paths::validate_app_id(id)?;
        }
        let directory = root.join("Applications/.rongos-locks");
        validate_transaction_roots(root, &directory)?;
        fs::create_dir_all(&directory).map_err(|e| AppError::io(&directory, e))?;
        validate_transaction_roots(root, &directory)?;
        let mut tx = Self {
            _registry: Self::lock(&directory.join("registry.lock"))?,
            directory,
            app: None,
        };
        if let Some(id) = app_id {
            tx.app = Some((id.to_owned(), tx.lock_app(id)?));
        }
        Ok(tx)
    }

    fn lock(path: &Path) -> Result<fs::File, AppError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|e| AppError::io(path, e))?;
        if !file
            .metadata()
            .map_err(|e| AppError::io(path, e))?
            .is_file()
        {
            return Err(AppError::InvalidField {
                field: "transaction_lock".into(),
                reason: "expected regular lock file".into(),
            });
        }
        file.lock().map_err(|e| AppError::io(path, e))?;
        Ok(file)
    }

    fn lock_app(&self, id: &str) -> Result<fs::File, AppError> {
        crate::paths::validate_app_id(id)?;
        Self::lock(&self.directory.join(format!("app-{id}.lock")))
    }

    fn recovery_lock(&self, id: &str) -> Result<Option<fs::File>, AppError> {
        if self.app.as_ref().is_some_and(|(held, _)| held == id) {
            return Ok(None);
        }
        self.lock_app(id).map(Some)
    }
}

#[derive(Clone, Debug)]
pub struct Lifecycle {
    root: PathBuf,
    host_arch: String,
    #[cfg(unix)]
    resolve_owner: fn(&crate::manifest::AppManifest) -> Result<(u32, u32), AppError>,
}

impl Lifecycle {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            host_arch: host_architecture(),
            #[cfg(unix)]
            resolve_owner: service_owner,
        }
    }

    pub fn with_host_arch(root: impl AsRef<Path>, host_arch: impl Into<String>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            host_arch: normalize_architecture(&host_arch.into()).to_owned(),
            #[cfg(unix)]
            resolve_owner: service_owner,
        }
    }

    pub fn registry_path(&self) -> PathBuf {
        self.root.join("var/lib/rongos/apps/registry.json")
    }

    pub fn list(&self) -> Result<Vec<AppRecord>, AppError> {
        let tx = Transaction::begin(&self.root, None)?;
        Ok(self.load_registry(&tx)?.apps.into_values().collect())
    }

    pub fn record(&self, app_id: &str) -> Result<AppRecord, AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        self.record_locked(&tx, app_id)
    }

    fn record_locked(&self, tx: &Transaction, app_id: &str) -> Result<AppRecord, AppError> {
        self.load_registry(tx)?
            .apps
            .remove(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })
    }

    pub fn register(&self, bundle_path: &Path) -> Result<AppRecord, AppError> {
        let bundle = Bundle::open(bundle_path)?;
        let verified = bundle.verify(&self.host_arch)?;
        let app_id = verified.manifest.id.clone();
        let paths = AppPaths::for_id(&self.root, &app_id)?;
        let tx = Transaction::begin(&self.root, Some(&app_id))?;
        validate_mutable_paths(&self.root, &paths)?;
        let mut registry = self.load_registry(&tx)?;
        if registry.apps.contains_key(&app_id) || artifact_exists(&paths.bundle)? {
            return Err(AppError::Duplicate {
                kind: "app",
                name: app_id,
            });
        }
        let staged = paths
            .bundle
            .with_file_name(format!(".{app_id}.registering.app"));
        let applications = self.root.join("Applications");
        let directory = applications.join(".rongos-transactions");
        fs::create_dir_all(&directory).map_err(|e| AppError::io(&directory, e))?;
        sync_directory(&applications)?;
        let register_journal = directory.join(format!("register-{app_id}.json"));
        let registry_path = self.registry_path();
        if let Some(parent) = registry_path.parent() {
            // The registry itself shares the data hierarchy. The install journal
            // must not own these directories, but their names must be durable.
            let mut directory = self.root.clone();
            for part in parent
                .strip_prefix(&self.root)
                .expect("registry within root")
            {
                let child = directory.join(part);
                if !artifact_exists(&child)? {
                    fs::create_dir(&child).map_err(|e| AppError::io(&child, e))?;
                }
                validate_existing_directory("registry_path", &child)?;
                sync_directory(&directory)?;
                directory = child;
            }
        }
        let signature_status =
            verified_signature_status(verified.manifest.signature.as_ref(), &verified.executable)?;
        let input_digest = verified_bundle_digest(&verified)?;
        let (_, digest) = self.copy_verified(&verified, &input_digest, &staged)?;
        let now = now();
        let record = AppRecord {
            app_id: app_id.clone(),
            bundle_path: paths.bundle.clone(),
            version: verified.manifest.version.clone(),
            architecture: self.host_arch.clone(),
            enabled: false,
            service_state: "registered".to_string(),
            digest,
            signature_status,
            installed_at: now,
            updated_at: now,
            data_path: paths.data.clone(),
            config_path: paths.config.clone(),
            cache_path: paths.cache.clone(),
            log_path: paths.log.clone(),
            runtime_path: paths.runtime.clone(),
        };
        let publication = (|| {
            registry.register(record.clone())?;
            let journal = RegisterJournal {
                record: record.clone(),
                staged_bundle: staged.clone(),
                target_bundle: paths.bundle.clone(),
            };
            let bytes =
                serde_json::to_vec(&journal).map_err(|source| AppError::RegistrySerialize {
                    path: register_journal.clone(),
                    source,
                })?;
            write_durable(&register_journal, &bytes)
        })();
        if let Err(error) = publication {
            // A parent sync error can occur after the journal rename.
            let cleanup = remove_path(&staged).and_then(|()| sync_directory(&applications));
            if cleanup.is_ok() && artifact_exists(&register_journal)? {
                fs::remove_file(&register_journal)
                    .map_err(|e| AppError::io(&register_journal, e))?;
                sync_directory(&directory)?;
            }
            cleanup?;
            return Err(error);
        }
        if let Err(error) = fs::rename(&staged, &paths.bundle) {
            remove_path(&register_journal)?;
            sync_directory(&directory)?;
            remove_path(&staged)?;
            return Err(AppError::io(&paths.bundle, error));
        }
        sync_directory(&applications)?;
        make_tree_read_only(&paths.bundle)?;
        self.verify_record(&record)?;
        if let Err(error) = registry.save_atomic(&registry_path) {
            if matches!(error, AppError::RegistrySync { .. }) {
                return Err(error);
            }
            remove_path(&register_journal)?;
            sync_directory(&directory)?;
            remove_path(&paths.bundle)?;
            sync_directory(&applications)?;
            return Err(error);
        }
        remove_path(&register_journal)?;
        sync_directory(&directory)?;
        Ok(record)
    }

    fn copy_verified(
        &self,
        source: &VerifiedBundle,
        expected: &str,
        staged: &Path,
    ) -> Result<(VerifiedBundle, String), AppError> {
        if artifact_exists(staged)? {
            return Err(AppError::InvalidField {
                field: "staging".into(),
                reason: "staging path already exists".into(),
            });
        }
        let result = (|| {
            copy_tree(&source.root, staged)?;
            let copy = self.verify_path(staged)?;
            let digest = verified_bundle_digest(&copy)?;
            if digest != expected {
                return Err(AppError::DigestMismatch {
                    path: "Bundle".into(),
                    expected: expected.into(),
                    actual: digest,
                });
            }
            if copy.manifest != source.manifest {
                return Err(AppError::InvalidField {
                    field: "manifest".into(),
                    reason: "manifest changed during copy".into(),
                });
            }
            Ok((copy, digest))
        })();
        if result.is_err() {
            remove_durable(staged)?;
        }
        result
    }

    pub fn verify_path(&self, bundle_path: &Path) -> Result<VerifiedBundle, AppError> {
        Bundle::open(bundle_path)?.verify(&self.host_arch)
    }

    pub fn verify(&self, app_id: &str) -> Result<VerifiedBundle, AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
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
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        let verified = self.verify_record(&record)?;
        if record.service_state == "removed" {
            return Err(AppError::NotInstalled {
                app_id: app_id.to_string(),
            });
        }
        let paths = paths_for_record(&record);
        validate_mutable_paths(&self.root, &paths)?;
        let service_units = authorized_services(&verified, &paths)?;
        let create_environment = !validate_manager_config(&self.root, &paths.config, false)?;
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
        let mut created_paths = std::collections::BTreeSet::new();
        for (key, path) in install_directories(&self.root, &paths) {
            if !artifact_exists(path)? {
                created_paths.insert(key);
            }
        }
        let mut journal = InstallJournal {
            record,
            config_path: generated_config.clone(),
            config_backup: config_backup.clone(),
            config_had_previous: had_config,
            phase: String::new(),
            created_paths,
            created_metadata: Default::default(),
            create_environment,
            original_metadata,
        };
        // Publish the complete creation plan before even the first mkdir.
        journal.persist(&journal_path, "prepared")?;
        let result = (|| {
            journal.create_missing(&self.root, &paths, &journal_path)?;
            let staged = stage_service_config(&paths.config, &service_units)?;
            let mut registry = AppRegistry::load(&self.registry_path())?;
            let current = registry
                .apps
                .get_mut(app_id)
                .ok_or_else(|| AppError::UnknownApp {
                    app_id: app_id.to_owned(),
                })?;
            if had_config {
                rename_config(&generated_config, &config_backup)?;
            }
            journal.persist(&journal_path, "backup_created")?;
            rename_config(&staged, &generated_config)?;
            validate_generated_units(&generated_config, &service_units)?;
            journal.persist(&journal_path, "config_switched")?;
            self.check_mutable_directories(
                &paths,
                &verified.manifest,
                DirectoryAction::Install(&journal),
            )?;
            if journal.create_environment {
                create_environment_file(&paths.config)?;
            }
            validate_manager_config(&self.root, &paths.config, true)?;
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
            if matches!(error, AppError::RegistrySync { .. }) {
                return Err(error);
            }
            journal.undo(&self.root, &paths, &journal_path)?;
            remove_path(&journal_path)?;
            sync_directory(&directory)?;
            return Err(error);
        }
        validate_generated_units(&generated_config, &service_units)?;
        remove_durable(&config_backup)?;
        remove_durable(&journal_path)?;
        Ok(())
    }

    pub fn enable(&self, app_id: &str) -> Result<(), AppError> {
        self.update_state(app_id, true, "enabled")
    }

    /// Revalidate the current grant and installation under one registry lock.
    pub fn check_enabled(&self, app_id: &str) -> Result<AppRecord, AppError> {
        self.check_start(app_id, None)
    }

    pub fn check_service(
        &self,
        app_id: &str,
        name: &str,
        digest: &str,
        declaration: &str,
    ) -> Result<AppRecord, AppError> {
        self.check_start(app_id, Some((name, digest, declaration)))
    }

    fn check_start(
        &self,
        app_id: &str,
        binding: Option<(&str, &str, &str)>,
    ) -> Result<AppRecord, AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        ensure_installed(&record)?;
        if !record.enabled {
            return Err(AppError::NotEnabled {
                app_id: app_id.into(),
            });
        }
        let verified = self.check_activation(&record)?;
        if let Some((name, digest, declaration)) = binding {
            use sha2::{Digest, Sha256};
            // The registry digest covers Info.plist (including the version).
            // Bind the renderer output too: renderer policy can change separately.
            let units = authorized_services(&verified, &paths_for_record(&record))?;
            if record.digest != digest
                || !units.iter().any(|(service, unit)| {
                    service == name
                        && format!("{:x}", Sha256::digest(unit.as_bytes())) == declaration
                })
            {
                return Err(config_error("stale or retired service declaration"));
            }
            self.pin_launch(&record, &verified)?;
        }
        Ok(record)
    }

    // ExecStartPre and ExecStart are separate processes. Under the same lock
    // as authorization, publish a sealed, digest-addressed mount source. A
    // switch may replace the active tree but never repurposes this pathname.
    fn pin_launch(&self, record: &AppRecord, verified: &VerifiedBundle) -> Result<(), AppError> {
        let target = launch_source(&paths_for_record(record), &record.digest)?;
        let directory = target.parent().unwrap();
        validate_transaction_roots(&self.root, directory)?;
        fs::create_dir_all(directory).map_err(|e| AppError::io(directory, e))?;
        for parent in directory.ancestors().take_while(|p| *p != self.root) {
            let metadata = DirectoryMetadata::capture(parent)?;
            #[cfg(unix)]
            if metadata.uid != unsafe { libc::geteuid() } || metadata.mode & 0o022 != 0 {
                return Err(config_error("untrusted launch directory"));
            }
        }
        if !artifact_exists(&target)? {
            let stage = directory.join(".staging.app");
            if artifact_exists(&stage)? {
                validate_recovery_artifact(&stage, true)?;
                remove_durable(&stage)?;
            }
            self.copy_verified(verified, &record.digest, &stage)?;
            make_tree_read_only(&stage)?;
            rename_durable(&stage, &target)?;
        }
        validate_recovery_artifact(&target, true)?;
        verify_installed_modes(&target)?;
        revalidate_registration_bundle(&target, record, &self.host_arch)?;
        Ok(())
    }

    fn check_activation(&self, record: &AppRecord) -> Result<VerifiedBundle, AppError> {
        let verified = self.validate_committed_config(record)?;
        self.check_mutable_directories(
            &paths_for_record(record),
            &verified.manifest,
            DirectoryAction::Verify,
        )?;
        authorize_enabled_capabilities(&self.root, record, &verified.manifest)?;
        // A shared worker UID cannot be authorized to control unrelated agents.
        // No agentd socket is mounted until a scoped control identity exists.
        if record.app_id == "org.rongos.factory" && !verified.manifest.services.is_empty() {
            return Err(config_error(
                "factory activation blocked: scoped agentd control is unavailable",
            ));
        }
        Ok(verified)
    }

    /// Check one protected operation. The trusted caller supplies its current
    /// context; neither user confirmation nor sandbox membership is persisted.
    pub fn authorize_operation(
        &self,
        app_id: &str,
        capability: &str,
        context: ApprovalContext,
    ) -> Result<(), AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        ensure_installed(&record)?;
        if !record.enabled {
            return Err(AppError::NotEnabled {
                app_id: app_id.into(),
            });
        }
        let verified = self.validate_committed_config(&record)?;
        self.check_mutable_directories(
            &paths_for_record(&record),
            &verified.manifest,
            DirectoryAction::Verify,
        )?;
        let manifest = &verified.manifest;
        authorize_enabled_capabilities(&self.root, &record, manifest)?;
        let policy = CapabilityPolicy::from_manifest(manifest)?;
        let name = CapabilityName::parse(capability)?;
        if CapabilityPolicy::automatic_allowed(&name)
            && manifest.capabilities.iter().any(|grant| {
                grant.name == name && grant.authorization == CapabilityAuthorization::Automatic
            })
        {
            return policy.authorize(capability, ApprovalContext::automatic_approved());
        }
        policy.authorize(capability, context)
    }

    pub fn disable(&self, app_id: &str) -> Result<(), AppError> {
        self.update_state(app_id, false, "disabled")
    }

    pub fn launch(&self, app_id: &str) -> Result<(), AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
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
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        ensure_installed(&record)?;
        let paths = paths_for_record(&record);
        validate_mutable_paths(&self.root, &paths)?;
        let verified = self.validate_committed_config(&record)?;
        self.check_mutable_directories(&paths, &verified.manifest, DirectoryAction::Verify)?;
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
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        ensure_installed(&record)?;
        Err(AppError::SupervisorUnavailable {
            app_id: app_id.to_string(),
        })
    }

    pub fn remove(&self, app_id: &str) -> Result<(), AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let record = self.record_locked(&tx, app_id)?;
        let paths = paths_for_record(&record);
        validate_mutable_paths(&self.root, &paths)?;
        let versions = self.version_root(app_id);
        validate_transaction_roots(&self.root, &versions)?;
        if record.enabled && !self.verify_record(&record)?.manifest.services.is_empty() {
            return Err(config_error(
                "disable services before removing an application",
            ));
        }
        for dir in [&paths.config, &paths.cache, &paths.log] {
            if artifact_exists(&dir.with_file_name(format!(".{app_id}.removing")))? {
                return Err(config_error("unclaimed local removal stage"));
            }
        }
        let transaction = self
            .root
            .join("Applications")
            .join(format!(".{app_id}.removing"));
        // An existing transaction may still own artifacts even if its journal is missing.
        fs::create_dir(&transaction).map_err(|source| AppError::io(&transaction, source))?;
        let journal = transaction.join("record.json");
        let record_bytes = serde_json::to_vec(&RemovalJournal {
            local_staging: true,
            record: record.clone(),
            phase: "pre_commit".to_string(),
            moved: Some(Vec::new()),
        })
        .map_err(|source| AppError::RegistrySerialize {
            path: journal.clone(),
            source,
        })?;
        write_durable(&journal, &record_bytes)?;
        sync_directory(&self.root.join("Applications"))?;
        self.finish_removal(record, transaction)
    }

    fn finish_removal(&self, record: AppRecord, transaction: PathBuf) -> Result<(), AppError> {
        let app_id = record.app_id.as_str();
        let journal = transaction.join("record.json");
        let paths = paths_for_record(&record);
        let versions = self.version_root(app_id);
        let movable = removal_artifacts(&paths, &versions);
        let mut moved = Vec::new();
        for (name, source) in movable {
            if artifact_exists(source)? {
                if name == "runtime" {
                    continue; // /run is disposable, often tmpfs. Never move it.
                }
                let destination = removal_stage(&transaction, name, source);
                if matches!(name, "config" | "cache" | "log") && artifact_exists(&destination)? {
                    return Err(config_error("removal stage already exists"));
                }
                if name == "bundle" {
                    // Only the directory itself needs write access to change parents.
                    allow_bundle_move(source)?;
                }
                if let Err(error) = fs::rename(source, &destination) {
                    // This source is not in `moved` yet. If resealing fails,
                    // leave the journal intact for the next recovery attempt.
                    if name == "bundle" {
                        make_tree_read_only(source)?;
                        verify_installed_modes(source)?;
                    }
                    restore_moved(&moved)?;
                    remove_path(&transaction)?;
                    return Err(AppError::io(source, error));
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
                    local_staging: true,
                    record: record.clone(),
                    phase: "pre_commit".to_string(),
                    moved: Some(moved_names),
                })
                .map_err(|source| AppError::RegistrySerialize {
                    path: journal.clone(),
                    source,
                })?;
                // Sync both sides of a cross-directory move before committing removal.
                // write_durable syncs the destination directory with its journal.
                let source_parent = source.parent().expect("managed removal path has a parent");
                if let Err(error) = sync_directory(source_parent)
                    .and_then(|()| write_durable(&journal, &journal_bytes))
                {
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
                local_staging: true,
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
            local_staging: true,
            record: record.clone(),
            phase: "committed".to_string(),
            moved: Some(moved_names),
        })
        .map_err(|source| AppError::RegistrySerialize {
            path: journal.clone(),
            source,
        })?;
        write_durable(&journal, &committed_journal)?;
        registry.save_atomic(&self.registry_path())?;
        cleanup_local_removal(&paths)?;
        for entry in fs::read_dir(&transaction).map_err(|source| AppError::io(&transaction, source))? {
            let entry = entry.map_err(|source| AppError::io(&transaction, source))?;
            if entry.file_name() != "record.json" {
                remove_path(&entry.path())?;
            }
        }
        sync_directory(&transaction)?;
        remove_path(&journal)?;
        sync_directory(&transaction)?;
        remove_path(&transaction)?;
        sync_directory(&self.root.join("Applications"))
    }

    pub fn upgrade(&self, bundle_path: &Path) -> Result<UpgradeResult, AppError> {
        let incoming = Bundle::open(bundle_path)?;
        let verified = incoming.verify(&self.host_arch)?;
        let app_id = verified.manifest.id.clone();
        let tx = Transaction::begin(&self.root, Some(&app_id))?;
        let old = self.record_locked(&tx, &app_id)?;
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
        let input_digest = verified_bundle_digest(&verified)?;
        let service_units = authorized_services(&verified, &paths)?;
        #[cfg(unix)]
        (self.resolve_owner)(&verified.manifest)?;
        let versions = self.version_root(&app_id);
        validate_transaction_roots(&self.root, &versions)?;
        fs::create_dir_all(&versions).map_err(|e| AppError::io(&versions, e))?;
        // The first upgrade may have created both version directory levels.
        sync_directory(&self.root.join("Applications/.rongos-versions"))?;
        sync_directory(&self.root.join("Applications"))?;
        let version = verified.manifest.version.clone();
        if old.version != version && old.version.eq_ignore_ascii_case(&version) {
            return Err(config_error("version collides on case-insensitive filesystem"));
        }
        let archive = versions.join(format!("{version}.app"));
        if versions.is_dir() {
            for entry in fs::read_dir(&versions).map_err(|source| AppError::io(&versions, source))? {
                let entry = entry.map_err(|source| AppError::io(&versions, source))?;
                if let Some(existing) = entry.file_name().to_str() {
                    if existing.ends_with(".app") &&
                       existing.trim_end_matches(".app").eq_ignore_ascii_case(&version) &&
                       existing.trim_end_matches(".app") != version {
                        return Err(config_error("version collides on case-insensitive filesystem"));
                    }
                }
            }
        }
        quarantine_failed_archive(&archive, &input_digest, &self.host_arch)?;
        reject_existing_archive(&archive, Some(&input_digest), &self.host_arch)?;
        // Retain diagnostics even if a later process reuses the same PID.
        let staging = loop {
            let path = versions.join(format!(
                ".incoming-{}-{}.app",
                std::process::id(),
                NEXT_JOURNAL_ID.fetch_add(1, Ordering::Relaxed)
            ));
            if !artifact_exists(&path)? && !artifact_exists(&path.with_extension("failed"))? {
                break path;
            }
        };
        let (copy, digest) = self.copy_verified(&verified, &input_digest, &staging)?;
        // Quarantine before checking. A crash, verification error or failed log
        // write must never leave an unmarked staging tree behind.
        let marker = staging.with_extension("failed");
        if let Err(error) = write_durable(
            &marker,
            b"exit_status=1\nstdout=\nstderr=staged health check incomplete\n",
        ) {
            remove_durable(&staging)?;
            return Err(error);
        }
        let checked = make_tree_read_only(&staging).and_then(|()| {
            health_check_at(
                &staging,
                &copy.manifest,
                &paths.log,
                &version,
                &self.host_arch,
            )
        });
        let failure = match checked {
            Ok(true) => None,
            Ok(false) => Some("no declared service".to_owned()),
            Err(AppError::Io { source, .. }) => {
                Some(format!("health check error ({:?})", source.kind()))
            }
            Err(_) => Some("health check error (staged Bundle verification failed)".to_owned()),
        };
        if let Some(reason) = failure {
            let details = health_diagnostics(Some(1), "", &reason);
            let diagnostics = paths.log.join(format!("upgrade-{version}.log"));
            // Publish the final diagnostic to the provisional marker first.
            // A failed upgrade log must not turn a health failure into an I/O
            // error when the private marker already contains the details.
            let updated = write_durable(&marker, details.as_bytes());
            let diagnostics = match (updated, write_durable(&diagnostics, details.as_bytes())) {
                (_, Ok(())) => diagnostics,
                (Ok(()), Err(_)) => marker,
                (Err(error), Err(_)) => return Err(error),
            };
            return Err(AppError::HealthCheckFailed {
                app_id,
                version,
                diagnostics,
            });
        }
        let result = self.switch_version(&old, &archive, &digest, &service_units, Some(&staging));
        remove_durable(&staging)?;
        remove_durable(&marker)?;
        result?;
        Ok(UpgradeResult {
            app_id,
            previous_version: old.version,
            version,
        })
    }

    // The atomic registry update is the commit point. Until then a newly
    // published archive is unmarked, even if the process dies during cleanup.
    fn switch_version(
        &self,
        old: &AppRecord,
        archive: &Path,
        expected: &str,
        units: &[(String, String)],
        incoming: Option<&Path>,
    ) -> Result<(), AppError> {
        let app_id = &old.app_id;
        let paths = paths_for_record(old);
        validate_manager_config(&self.root, &paths.config, true)?;
        validate_mutable_paths(&self.root, &paths)?;
        self.provision_runtime(&paths, &self.verify_record(old)?.manifest)?;
        let original_metadata = version_directory_snapshot(&paths)?;
        let journal_path = self.version_journal_path(app_id);
        let mut journal = VersionJournal {
            record: old.clone(),
            phase: "pre_archive".into(),
            original_metadata: Some(original_metadata),
            current_bundle: paths.bundle.clone(),
            old_archive: self
                .version_root(app_id)
                .join(format!("{}.app", old.version)),
            incoming_archive: incoming.map(|_| archive.to_owned()),
            incoming_archive_preexisting: incoming.is_some() && artifact_exists(archive)?,
            config_path: paths.config.join(".generated"),
            config_backup: paths.config.join(".generated.previous"),
            config_had_previous: artifact_exists(&paths.config.join(".generated"))?,
        };
        if journal.config_had_previous {
            validate_recovery_artifact(&journal.config_path, true)?;
        }
        if artifact_exists(&journal.config_backup)? {
            return Err(AppError::InvalidField {
                field: "config_backup".into(),
                reason: "unclaimed generated config backup".into(),
            });
        }
        let staged = paths
            .bundle
            .with_file_name(format!(".{app_id}.activating.app"));
        if artifact_exists(&staged)? {
            return Err(AppError::Duplicate {
                kind: "stage",
                name: app_id.clone(),
            });
        }
        let mut registry = AppRegistry::load(&self.registry_path())?;
        if registry.apps.get(app_id) != Some(old) {
            return Err(AppError::InvalidField {
                field: "registry".into(),
                reason: "active version changed".into(),
            });
        }
        let directory = self.root.join("Applications/.rongos-transactions");
        fs::create_dir_all(&directory).map_err(|e| AppError::io(&directory, e))?;
        if incoming.is_some() {
            // Staging and health evaluation can take time. Check again before
            // creating a journal that would claim this archive during replay.
            reject_existing_archive(archive, Some(&expected.to_owned()), &self.host_arch)?;
        }
        journal.persist(&journal_path, "pre_archive")?;
        let result = (|| {
            if let Some(incoming) = incoming {
                if !artifact_exists(archive)? {
                    rename_durable(incoming, archive)?;
                    journal.persist(&journal_path, "archived")?;
                } else {
                    if verified_bundle_digest(&Bundle::open(archive)?.verify(&self.host_arch)?)? != expected {
                        return Err(config_error("existing archive digest mismatch"));
                    }
                    journal.persist(&journal_path, "archived")?;
                }
            }
            let source = self.verify_path(archive)?;
            let (copy, digest) = self.copy_verified(&source, expected, &staged)?;
            let staged_config = stage_service_config(&paths.config, units)?;
            if journal.config_had_previous {
                rename_config(&journal.config_path, &journal.config_backup)?;
            }
            rename_config(&staged_config, &journal.config_path)?;
            validate_generated_units(&journal.config_path, units)?;
            journal.persist(&journal_path, "config_switched")?;
            remove_durable(&journal.old_archive.with_extension("committed"))?;
            remove_durable(&journal.old_archive)?;
            move_bundle(&paths.bundle, &journal.old_archive)?;
            rename_durable(&staged, &paths.bundle)?;
            make_tree_read_only(&paths.bundle)?;
            let mut current = old.clone();
            current.version = copy.manifest.version;
            current.digest = digest;
            current.architecture = self.host_arch.clone();
            current.signature_status = "unsigned".into();
            current.updated_at = now();
            let selected = self.verify_record(&current)?;
            self.check_mutable_directories(
                &paths,
                &selected.manifest,
                DirectoryAction::Version(&journal),
            )?;
            registry.apps.insert(app_id.clone(), current);
            registry.save_atomic(&self.registry_path())
        })();
        // Use the same commit decision and recovery steps for synchronous
        // errors and crashes, including failures publishing a phase update.
        if matches!(result, Err(AppError::RegistrySync { .. })) {
            return result;
        }
        let persisted = AppRegistry::load(&self.registry_path())?;
        self.finish_version(&journal_path, &journal, &persisted)?;
        result
    }

    pub fn rollback(&self, app_id: &str) -> Result<RollbackResult, AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let current = self.record_locked(&tx, app_id)?;
        ensure_installed(&current)?;
        self.verify_record(&current)?;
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
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => continue,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(AppError::io(&path, error)),
            };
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
                    if let Some(digest) = committed_digest(&path, &verified)? {
                        candidates.push((version, path, verified, digest));
                    }
                }
            }
        }
        let rollback_target = std::env::var("RONGOS_ROLLBACK_VERSION").ok();
        let (previous_version, previous_path, previous_verified, previous_digest) = candidates
            .into_iter()
            .filter(|candidate| rollback_target.as_deref().is_none_or(|target| candidate.0 == target))
            .max_by(|left, right| compare_versions(&left.0, &right.0))
            .ok_or_else(|| AppError::NoRollbackVersion {
                app_id: app_id.to_string(),
            })?;
        let paths = paths_for_record(&current);
        if current.enabled {
            authorize_enabled_capabilities(&self.root, &current, &previous_verified.manifest)?;
        }
        validate_mutable_paths(&self.root, &paths)?;
        let service_units = authorized_services(&previous_verified, &paths)?;
        #[cfg(unix)]
        (self.resolve_owner)(&previous_verified.manifest)?;
        self.switch_version(
            &current,
            &previous_path,
            &previous_digest,
            &service_units,
            None,
        )?;
        Ok(RollbackResult {
            app_id: app_id.to_string(),
            version: previous_version,
        })
    }

    fn load_registry(&self, tx: &Transaction) -> Result<AppRegistry, AppError> {
        validate_transaction_roots(
            &self.root,
            &self.root.join("Applications/.rongos-transactions"),
        )?;
        let registry_path = self.registry_path();
        let mut registry = AppRegistry::load(&registry_path)?;
        self.recover_registration_transactions(tx, &mut registry)?;
        if self.recover_removal_transactions(tx, &mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        self.recover_version_transactions(tx, &registry)?;
        if self.recover_install_transactions(tx, &mut registry)? {
            registry.save_atomic(&registry_path)?;
        }
        // Replay owned journals before looking for copies left by a crash
        // before journal publication. The registry lock excludes live writers.
        self.quarantine_orphans(tx)?;
        Ok(registry)
    }

    fn quarantine_orphans(&self, tx: &Transaction) -> Result<(), AppError> {
        let applications = self.root.join("Applications");
        for entry in fs::read_dir(&applications).map_err(|e| AppError::io(&applications, e))? {
            let entry = entry.map_err(|e| AppError::io(&applications, e))?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .and_then(|s| s.strip_prefix('.'))
                .and_then(|s| s.strip_suffix(".registering.app"))
            else {
                continue;
            };
            if crate::paths::validate_app_id(id).is_err() {
                continue;
            }
            let _lock = tx.recovery_lock(id)?;
            let orphan = entry.path();
            validate_recovery_artifact(&orphan, true)?;
            // Never activate or recursively delete an unjournaled copy.
            let quarantine = applications.join(format!(
                ".{id}.registering-{}-{}.orphan",
                std::process::id(),
                NEXT_JOURNAL_ID.fetch_add(1, Ordering::Relaxed)
            ));
            if artifact_exists(&quarantine)? {
                return Err(AppError::Duplicate {
                    kind: "quarantine",
                    name: id.into(),
                });
            }
            fs::rename(&orphan, &quarantine).map_err(|e| AppError::io(&orphan, e))?;
            sync_directory(&applications)?;
        }
        let versions = applications.join(".rongos-versions");
        validate_transaction_roots(&self.root, &versions)?;
        if !artifact_exists(&versions)? {
            return Ok(());
        }
        for entry in fs::read_dir(&versions).map_err(|e| AppError::io(&versions, e))? {
            let entry = entry.map_err(|e| AppError::io(&versions, e))?;
            let name = entry.file_name();
            let Some(id) = name
                .to_str()
                .filter(|id| crate::paths::validate_app_id(id).is_ok())
            else {
                continue;
            };
            let dir = entry.path();
            validate_transaction_roots(&self.root, &dir)?;
            for candidate in fs::read_dir(&dir).map_err(|e| AppError::io(&dir, e))? {
                let candidate = candidate.map_err(|e| AppError::io(&dir, e))?;
                let name = candidate.file_name();
                if name
                    .to_str()
                    .is_some_and(|n| is_retry_directory_name(n))
                {
                    let _lock = tx.recovery_lock(id)?;
                    recover_quarantine(&candidate.path(), &self.host_arch)?;
                    continue;
                }
                if !name
                    .to_str()
                    .is_some_and(|s| s.starts_with(".incoming-") && s.ends_with(".app"))
                {
                    continue;
                }
                let _lock = tx.recovery_lock(id)?;
                let path = candidate.path();
                validate_recovery_artifact(&path, true)?;
                let marker = path.with_extension("failed");
                make_tree_read_only(&path)?;
                verify_installed_modes(&path)?;
                if artifact_exists(&marker)? {
                    validate_recovery_artifact(&marker, false)?;
                } else if !artifact_exists(&path.with_extension("committed"))? {
                    write_marker(&path)?;
                }
            }
        }
        Ok(())
    }

    fn recover_registration_transactions(
        &self,
        tx: &Transaction,
        registry: &mut AppRegistry,
    ) -> Result<(), AppError> {
        let directory = self.root.join("Applications/.rongos-transactions");
        if !directory.is_dir() {
            return Ok(());
        }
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
            validate_recovery_artifact(&path, false)?;
            let bytes = fs::read(&path).map_err(|source| AppError::io(&path, source))?;
            let journal: RegisterJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: path.clone(),
                    source,
                })?;
            let _app_lock = tx.recovery_lock(&journal.record.app_id)?;
            crate::manifest::validate_version(&journal.record.version)?;
            let expected_paths = AppPaths::for_id(&self.root, &journal.record.app_id)?;
            validate_transaction_roots(&self.root, &self.version_root(&journal.record.app_id))?;
            let legacy_stage = expected_paths
                .bundle
                .with_file_name(format!(".{}.app.registering", journal.record.app_id));
            let stage = expected_paths
                .bundle
                .with_file_name(format!(".{}.registering.app", journal.record.app_id));
            validate_journal_path(
                &self.root,
                "staged_bundle",
                &journal.staged_bundle,
                if journal.staged_bundle == legacy_stage {
                    &legacy_stage
                } else {
                    &stage
                },
            )?;
            validate_journal_path(
                &self.root,
                "target_bundle",
                &journal.target_bundle,
                &expected_paths.bundle,
            )?;
            let record = &journal.record;
            validate_journal_path(
                &self.root,
                "registration_journal",
                &path,
                &directory.join(format!("register-{}.json", record.app_id)),
            )?;
            let existing = registry.apps.get(&record.app_id);
            if existing.is_some_and(|stored| stored != record)
                || paths_for_record(record) != expected_paths
            {
                return Err(AppError::InvalidField {
                    field: "registration_journal".into(),
                    reason: "record differs from registered application or derived paths".into(),
                });
            }
            let target = &journal.target_bundle;
            let staged = &journal.staged_bundle;
            let has_staged = artifact_exists(staged)?;
            if has_staged {
                validate_recovery_artifact(staged, true)?;
            }
            if !artifact_exists(target)? {
                if !has_staged {
                    return Err(AppError::InvalidField {
                        field: "registration_journal".into(),
                        reason: "both staged and target Bundles are missing".into(),
                    });
                }
                if staged == &stage {
                    revalidate_registration_bundle(staged, record, &self.host_arch)?;
                }
                fs::rename(staged, target).map_err(|e| AppError::io(target, e))?;
            } else if has_staged {
                return Err(AppError::InvalidField {
                    field: "registration_journal".into(),
                    reason: "both registration paths exist".into(),
                });
            }
            sync_directory(&self.root.join("Applications"))?;
            validate_recovery_artifact(target, true)?;
            revalidate_registration_bundle(target, record, &self.host_arch)?;
            make_tree_read_only(target)?;
            self.verify_record(record)?;
            if existing.is_none() {
                registry.register(record.clone())?;
            }
            registry.save_atomic(&self.registry_path())?;
            remove_path(&path)?;
            sync_directory(&directory)?;
        }
        Ok(())
    }

    fn recover_removal_transactions(
        &self,
        tx: &Transaction,
        registry: &mut AppRegistry,
    ) -> Result<bool, AppError> {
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
            let _app_lock = tx.recovery_lock(app_id)?;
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
                let mut clean = true;
                for child in fs::read_dir(&path).map_err(|source| AppError::io(&path, source))? {
                    let child = child.map_err(|source| AppError::io(&path, source))?;
                    let temp = child.file_name().to_str()
                        .and_then(|name| name.strip_prefix(".record.json.tmp-"))
                        .and_then(|suffix| suffix.split_once('-'))
                        .is_some_and(|(pid, seq)| pid.parse::<u32>().is_ok() && seq.parse::<u64>().is_ok());
                    if temp && child.file_type().map_err(|source| AppError::io(child.path(), source))?.is_file() {
                        fs::remove_file(child.path()).map_err(|source| AppError::io(child.path(), source))?;
                    } else {
                        clean = false;
                    }
                }
                if clean {
                    fs::remove_dir(&path).map_err(|source| AppError::io(&path, source))?;
                    sync_directory(&applications)?;
                    recovered = true;
                }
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
            let versions = self.version_root(app_id);
            validate_transaction_roots(&self.root, &versions)?;
            if journal_state.phase == "committed" {
                // Older removal journals may still have the archive tree in place.
                if artifact_exists(&versions)? {
                    let retired = path.join("versions");
                    if artifact_exists(&retired)? {
                        return Err(AppError::InvalidField {
                            field: "removal_transaction".into(),
                            reason: "conflicting version histories".into(),
                        });
                    }
                    fs::rename(&versions, &retired).map_err(|e| AppError::io(&versions, e))?;
                    sync_directory(&applications.join(".rongos-versions"))?;
                    sync_directory(&path)?;
                }
                let paths = AppPaths::for_id(&self.root, app_id)?;
                validate_mutable_paths(&self.root, &paths)?;
                registry.apps.remove(app_id);
                registry.save_atomic(&self.registry_path())?;
                if journal_state.local_staging {
                    cleanup_local_removal(&paths)?;
                }
                for child in fs::read_dir(&path).map_err(|source| AppError::io(&path, source))? {
                    let child = child.map_err(|source| AppError::io(&path, source))?;
                    if child.file_name() != "record.json" {
                        remove_path(&child.path())?;
                    }
                }
                sync_directory(&path)?;
                remove_path(&journal)?;
                sync_directory(&path)?;
                remove_path(&path)?;
                sync_directory(&applications)?;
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
            for (name, original) in removal_artifacts(&expected_paths, &versions) {
                let staged = if journal_state.local_staging {
                    removal_stage(&path, name, original)
                } else {
                    path.join(name)
                };
                if artifact_exists(&staged)? {
                    validate_recovery_artifact(&staged, true)?;
                    if name == "runtime" {
                        // Older journals may hold a previous boot's runtime tree.
                        fs::remove_dir_all(&staged).map_err(|e| AppError::io(&staged, e))?;
                        sync_directory(&path)?;
                        continue;
                    }
                    moved.push((original.to_owned(), staged));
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

    fn validate_committed_config(&self, record: &AppRecord) -> Result<VerifiedBundle, AppError> {
        let active = self.verify_record(record)?;
        let paths = paths_for_record(record);
        validate_manager_config(&self.root, &paths.config, true)?;
        let expected = authorized_services(&active, &paths)?;
        validate_generated_units(&paths.config.join(".generated"), &expected)?;
        Ok(active)
    }

    fn recover_install_transactions(
        &self,
        tx: &Transaction,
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
            let _app_lock = tx.recovery_lock(&journal.record.app_id)?;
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
                crate::registry::sync_registry_parent(&self.registry_path())?;
                let verified = self.verify_record(current)?;
                validate_mutable_paths(&self.root, &expected_paths)?;
                validate_manager_config(&self.root, &expected_paths.config, false)?;
                self.check_mutable_directories(
                    &expected_paths,
                    &verified.manifest,
                    DirectoryAction::Install(&journal),
                )?;
                self.validate_committed_config(current)?;
                // Retry the parent barrier if the previous unlink succeeded
                // but its sync did not. Never retire the journal before it.
                sync_directory(&expected_paths.config)?;
                if artifact_exists(&journal.config_backup)? {
                    validate_recovery_artifact(&journal.config_backup, true)?;
                    remove_durable(&journal.config_backup)?;
                }
            } else {
                return Err(AppError::InvalidField {
                    field: "install_journal".into(),
                    reason: "registry changed during install".into(),
                });
            }
            remove_durable(&expected_paths.config.join(".generated.staging"))?;
            remove_durable(&path)?;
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

    fn recover_version_transactions(
        &self,
        tx: &Transaction,
        registry: &AppRegistry,
    ) -> Result<(), AppError> {
        let directory = self.root.join("Applications/.rongos-transactions");
        if !directory.is_dir() {
            return Ok(());
        }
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
            validate_recovery_artifact(&journal_path, false)?;
            let bytes =
                fs::read(&journal_path).map_err(|source| AppError::io(&journal_path, source))?;
            let journal: VersionJournal =
                serde_json::from_slice(&bytes).map_err(|source| AppError::RegistryParse {
                    path: journal_path.clone(),
                    source,
                })?;
            let _app_lock = tx.recovery_lock(&journal.record.app_id)?;
            crate::manifest::validate_version(&journal.record.version)?;
            let expected_paths = AppPaths::for_id(&self.root, &journal.record.app_id)?;
            validate_transaction_roots(&self.root, &self.version_root(&journal.record.app_id))?;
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
            self.finish_version(&journal_path, &journal, registry)?;
        }
        Ok(())
    }

    fn finish_version(
        &self,
        journal_path: &Path,
        journal: &VersionJournal,
        registry: &AppRegistry,
    ) -> Result<(), AppError> {
        let old = &journal.record;
        let id = &old.app_id;
        validate_journal_path(
            &self.root,
            "version_journal",
            journal_path,
            &self.version_journal_path(id),
        )?;
        let current = registry
            .apps
            .get(id)
            .ok_or_else(|| AppError::UnknownApp { app_id: id.clone() })?;
        let versions = self.version_root(id);
        let paths = AppPaths::for_id(&self.root, id)?;
        validate_mutable_paths(&self.root, &paths)?;
        if let Some(archive) = &journal.incoming_archive {
            let version = archive
                .file_stem()
                .and_then(|v| v.to_str())
                .unwrap_or_default();
            crate::manifest::validate_version(version)?;
            validate_journal_path(
                &self.root,
                "incoming_archive",
                archive,
                &versions.join(format!("{version}.app")),
            )?;
            if version == old.version
                || (current.version != old.version && current.version != version)
            {
                return Err(AppError::InvalidField {
                    field: "incoming_archive".into(),
                    reason: "unexpected journal version".into(),
                });
            }
            if artifact_exists(archive)? {
                validate_recovery_artifact(archive, true)?;
            }
        }
        for path in [
            &journal.current_bundle,
            &journal.old_archive,
            &journal.config_path,
            &journal.config_backup,
        ] {
            if artifact_exists(path)? {
                validate_recovery_artifact(path, true)?;
            }
        }
        // A crash may have occurred after a rename but before its fsync.
        // Repeat these barriers on replay before confirming the registry,
        // publishing either marker, or retiring the journal.
        if artifact_exists(&versions)? {
            sync_move_parents(&journal.current_bundle, &journal.old_archive)?;
        } else {
            sync_directory(&self.root.join("Applications"))?;
        }
        if current.version == old.version {
            if let Some(archive) = &journal.incoming_archive {
                if !journal.incoming_archive_preexisting && artifact_exists(archive)? {
                    write_marker(archive)?;
                    remove_durable(&archive.with_extension("committed"))?;
                }
            }
            // A duplicate of the active version may already exist in the
            // archive directory. Never replace an intact active copy with it.
            if revalidate_registration_bundle(&journal.current_bundle, current, &self.host_arch)
                .is_err()
            {
                revalidate_registration_bundle(&journal.old_archive, current, &self.host_arch)?;
                remove_durable(&journal.current_bundle)?;
                move_bundle(&journal.old_archive, &journal.current_bundle)?;
            }
            make_tree_read_only(&journal.current_bundle)?;
            self.verify_record(current)?;
            restore_config(
                &journal.config_path,
                &journal.config_backup,
                journal.config_had_previous,
            )?;
            if let Some(original) = &journal.original_metadata {
                let active = self.verify_record(current)?;
                self.provision_runtime(&paths, &active.manifest)?;
                #[cfg(unix)]
                DirectoryMetadata::capture(&paths.runtime)?
                    .installed(
                        "runtime",
                        (self.resolve_owner)(&active.manifest)?,
                        (unsafe { libc::geteuid() }, unsafe { libc::getegid() }),
                    )?
                    .restore(&paths.runtime)?;
                for (key, path) in mutable_directories(&paths) {
                    if !matches!(key, "config" | "runtime") {
                        original
                            .get(key)
                            .ok_or_else(|| config_error("incomplete version directory snapshot"))?
                            .restore(path)?;
                    }
                }
            }
        } else {
            crate::registry::sync_registry_parent(&self.registry_path())?;
            let selected = self.validate_committed_config(current)?;
            self.check_mutable_directories(
                &paths,
                &selected.manifest,
                DirectoryAction::Version(journal),
            )?;
            // Publish proof of prior activation only after the registry commits.
            revalidate_registration_bundle(&journal.old_archive, old, &self.host_arch)?;
            commit_archive(&journal.old_archive, &old.digest)?;
            if let Some(archive) = &journal.incoming_archive {
                revalidate_registration_bundle(archive, current, &self.host_arch)?;
                commit_archive(archive, &current.digest)?;
            }
            remove_durable(&journal.config_backup)?;
        }
        remove_durable(
            &journal
                .current_bundle
                .with_file_name(format!(".{id}.activating.app")),
        )?;
        remove_durable(&journal.config_path.with_file_name(".generated.staging"))?;
        remove_durable(journal_path)
    }

    fn update_state(&self, app_id: &str, enabled: bool, state: &str) -> Result<(), AppError> {
        let tx = Transaction::begin(&self.root, Some(app_id))?;
        let mut registry = self.load_registry(&tx)?;
        let current = registry
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        ensure_installed(current)?;
        if enabled {
            self.check_activation(current)?;
        }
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
    let approvals = if manifest
        .capabilities
        .iter()
        .any(|grant| grant.authorization == CapabilityAuthorization::AdminApproval)
    {
        load_approvals(root, &record.app_id)?
    } else {
        Default::default()
    };
    for grant in &manifest.capabilities {
        let context = match grant.authorization {
            CapabilityAuthorization::Automatic => {
                if !CapabilityPolicy::automatic_allowed(&grant.name) {
                    return Err(AppError::CapabilityApprovalRequired {
                        capability: grant.name.to_string(),
                        level: "automatic".into(),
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
            CapabilityAuthorization::GatewayOnly => ApprovalContext::via_gateway(),
            CapabilityAuthorization::ReadOnly => ApprovalContext::default(),
            // The bound manifest persists these requests, not a permanent
            // confirmation or sandbox assertion. Network access is a static
            // unit permission, so it cannot be deferred to an operation.
            CapabilityAuthorization::UserConfirmation | CapabilityAuthorization::SandboxOnly => {
                if matches!(grant.name.as_str(), "network.external" | "network.gateway") {
                    policy.authorize(grant.name.as_str(), ApprovalContext::default())?;
                }
                continue;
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
    crate::paths::validate_app_id(app_id)?;
    let mut directory = root.to_owned();
    let invalid = || AppError::InvalidField {
        field: "approval_path".into(),
        reason: "approval policy requires trusted directories and a manager-owned 0600 file".into(),
    };
    #[cfg(not(unix))]
    {
        let _ = (directory, app_id);
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let manager = unsafe { libc::geteuid() };
        // Walk from the configured boundary, before accessing any child through it.
        for component in ["", "etc", "rongos", "app-approvals"] {
            if !component.is_empty() {
                directory.push(component);
            }
            let metadata = match fs::symlink_metadata(&directory) {
                Ok(metadata) => metadata,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
                Err(e) => return Err(AppError::io(&directory, e)),
            };
            let owner_ok =
                metadata.uid() == manager || (component != "app-approvals" && metadata.uid() == 0);
            if !metadata.is_dir() || !owner_ok || metadata.mode() & 0o022 != 0 {
                return Err(invalid());
            }
        }
        let path = directory.join(format!("{app_id}.json"));
        let bytes = crate::paths::read_single_link_file(&path, "approval_path", |metadata| {
            if metadata.uid() != manager || metadata.mode() & 0o7777 != 0o600 {
                return Err(invalid());
            }
            Ok(())
        })?;
        match bytes {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|source| AppError::RegistryParse { path, source }),
            None => Ok(Default::default()),
        }
    }
}

fn launch_source(paths: &AppPaths, digest: &str) -> Result<PathBuf, AppError> {
    let hex = digest
        .strip_prefix("sha256:")
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| config_error("invalid launch digest"))?;
    Ok(paths
        .bundle
        .parent()
        .unwrap()
        .join(".rongos-versions")
        .join(paths.data.file_name().unwrap())
        .join(".launch")
        .join(format!("{hex}.app")))
}

fn authorized_services(
    bundle: &VerifiedBundle,
    paths: &AppPaths,
) -> Result<Vec<(String, String)>, AppError> {
    validate_declared_capabilities(&bundle.manifest)?;
    if bundle.manifest.services.is_empty() {
        return Ok(Vec::new());
    }
    let source = launch_source(paths, &verified_bundle_digest(bundle)?)?;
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
                ServiceUnit::render_for_bundle_at(
                    &bundle.manifest,
                    service,
                    paths,
                    &bundle.root,
                    &source,
                )?,
            ))
        })
        .collect()
}

// A cross-directory rename changes two directory entries. Sync the new
// name before the old one, and avoid a redundant sync for sibling renames.
fn sync_move_parents(from: &Path, to: &Path) -> Result<(), AppError> {
    let destination = to.parent().expect("managed destination has a parent");
    let source = from.parent().expect("managed source has a parent");
    sync_directory(destination)?;
    if source != destination {
        sync_directory(source)?;
    }
    Ok(())
}

fn rename_durable(from: &Path, to: &Path) -> Result<(), AppError> {
    fs::rename(from, to).map_err(|e| AppError::io(to, e))?;
    sync_move_parents(from, to)
}

fn remove_durable(path: &Path) -> Result<(), AppError> {
    if artifact_exists(path)? {
        remove_path(path)?;
        sync_directory(path.parent().expect("managed artifact has a parent"))?;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    fs::File::open(path)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| AppError::io(path, e))?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// The generated trees are siblings. Sync the renamed entry before recording
// the new phase in the journal, which lives on a possibly different volume.
fn rename_config(from: &Path, to: &Path) -> Result<(), AppError> {
    let parent = to.parent().ok_or_else(|| AppError::InvalidField {
        field: "generated_config".into(),
        reason: "missing config parent".into(),
    })?;
    fs::rename(from, to).map_err(|e| AppError::io(to, e))?;
    sync_directory(to)?;
    sync_directory(parent)
}

fn stage_service_config(
    config_path: &Path,
    units: &[(String, String)],
) -> Result<PathBuf, AppError> {
    validate_recovery_artifact(config_path, true)?;
    let staged = config_path.join(".generated.staging");
    remove_path(&staged)?;
    create_private_directory(&staged)?;
    let result = (|| {
        for (name, unit) in units {
            write_durable(&staged.join(format!("{name}.service")), unit.as_bytes())?;
        }
        // Empty service sets also require a durable directory.
        sync_directory(&staged)?;
        sync_directory(config_path)
    })();
    if let Err(error) = result {
        remove_path(&staged)?;
        return Err(error);
    }
    Ok(staged)
}

fn validate_generated_units(dir: &Path, units: &[(String, String)]) -> Result<(), AppError> {
    validate_recovery_artifact(dir, true)?;
    #[cfg(unix)]
    {
        let metadata = DirectoryMetadata::capture(dir)?;
        if metadata.uid != unsafe { libc::geteuid() } || metadata.mode != 0o700 {
            return Err(config_error(
                "generated config must be private and manager-owned",
            ));
        }
    }
    let mismatch = || AppError::InvalidField {
        field: "generated_config".into(),
        reason: "generated units differ from the active Bundle".into(),
    };
    let mut expected: std::collections::BTreeMap<_, _> = units
        .iter()
        .map(|(name, unit)| {
            (
                std::ffi::OsString::from(format!("{name}.service")),
                unit.as_bytes(),
            )
        })
        .collect();
    for entry in fs::read_dir(dir).map_err(|e| AppError::io(dir, e))? {
        let entry = entry.map_err(|e| AppError::io(dir, e))?;
        let path = entry.path();
        let bytes = expected.remove(&entry.file_name()).ok_or_else(mismatch)?;
        let meta = manager_file(&path)?;
        if meta.len() != bytes.len() as u64
            || fs::read(&path).map_err(|e| AppError::io(&path, e))? != bytes
        {
            return Err(mismatch());
        }
    }
    if !expected.is_empty() {
        return Err(mismatch());
    }
    Ok(())
}

fn restore_config(config: &Path, backup: &Path, had_config: bool) -> Result<(), AppError> {
    if had_config && artifact_exists(config)? && !artifact_exists(backup)? {
        return Ok(());
    }
    if had_config {
        if artifact_exists(config)? {
            remove_path(config)?;
        }
        rename_config(backup, config)?;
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
        validate_recovery_artifact(parent, true)?;
    }
    write_durable(path, health_diagnostics(status, stdout, stderr).as_bytes())
}

fn health_diagnostics(status: Option<i32>, stdout: &str, stderr: &str) -> String {
    format!(
        "exit_status={}\nstdout={}\nstderr={}\n",
        status.map_or_else(|| "terminated".to_string(), |code| code.to_string()),
        stdout,
        stderr
    )
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("journal");
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Exclusive creation applies only to the sibling temporary file. A
    // pre-existing diagnostic marker is replaced atomically, never truncated.
    let (temp, mut file) = loop {
        let sequence = NEXT_JOURNAL_ID.fetch_add(1, Ordering::Relaxed);
        let temp = path.with_file_name(format!(".{name}.tmp-{}-{sequence}", std::process::id()));
        match options.open(&temp) {
            Ok(file) => break (temp, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(AppError::io(temp, error)),
        }
    };
    let result = (|| {
        file.write_all(bytes)
            .map_err(|source| AppError::io(&temp, source))?;
        file.sync_all()
            .map_err(|source| AppError::io(&temp, source))?;
        fs::rename(&temp, path).map_err(|source| AppError::io(path, source))?;
        if let Some(parent) = path.parent() {
            sync_directory(parent)?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_marker(bundle: &Path) -> Result<(), AppError> {
    write_durable(&bundle.with_extension("failed"), b"uncommitted upgrade")
}

fn reject_existing_archive(
    archive: &Path,
    expected: Option<&String>,
    host_arch: &str,
) -> Result<(), AppError> {
    let committed = archive.with_extension("committed");
    if artifact_exists(archive)? || artifact_exists(&committed)? {
        if let Some(expected) = expected {
            if !artifact_exists(archive)? && artifact_exists(&committed)? {
                return Err(AppError::Duplicate {
                    kind: "version",
                    name: archive.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
                });
            }
            if artifact_exists(archive)? && !artifact_exists(&archive.with_extension("failed"))? {
                let verified = Bundle::open(archive)?.verify(host_arch)?;
                if committed_digest(archive, &verified)?.as_deref() == Some(expected.as_str()) {
                    verify_installed_modes(archive)?;
                    return Ok(());
                }
            }
        }
        return Err(AppError::Duplicate {
            kind: "version",
            name: archive
                .file_stem()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
        });
    }
    Ok(())
}

fn quarantine_failed_archive(
    archive: &Path,
    expected: &str,
    host_arch: &str,
) -> Result<(), AppError> {
    let marker = archive.with_extension("failed");
    if !artifact_exists(&marker)? {
        return Ok(());
    }
    let version = archive.file_stem().unwrap().to_str().unwrap();
    if !artifact_exists(archive)?
        || artifact_exists(&archive.with_extension("committed"))?
        || verified_bundle_digest(&Bundle::open(archive)?.verify(host_arch)?)? != expected
    {
        return Err(AppError::Duplicate {
            kind: "version",
            name: version.into(),
        });
    }
    validate_recovery_artifact(&marker, false)?;
    let parent = archive.parent().unwrap();
    // Exclusive mkdir handles PID reuse as well as separate invocations.
    let quarantine = loop {
        let seq = NEXT_JOURNAL_ID.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!(".{version}.retry-{}-{seq}", std::process::id()));
        match fs::create_dir(&dir) {
            Ok(()) => break dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(AppError::io(dir, e)),
        }
    };
    sync_directory(parent)?;
    write_durable(&quarantine.join("pending"), expected.as_bytes())?;
    recover_quarantine(&quarantine, host_arch)
}

fn is_retry_directory_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else { return false };
    let Some((version, suffix)) = rest.rsplit_once(".retry-") else { return false };
    if crate::manifest::validate_version(version).is_err() { return false }
    let mut parts = suffix.split('-');
    parts.next().is_some_and(|value| value.chars().all(|c| c.is_ascii_digit()))
        && parts.next().is_some_and(|value| value.chars().all(|c| c.is_ascii_digit()))
        && parts.next().is_none()
}

fn recover_quarantine(dir: &Path, host_arch: &str) -> Result<(), AppError> {
    validate_recovery_artifact(dir, true)?;
    let pending = dir.join("pending");
    if !artifact_exists(&pending)? {
        return Ok(());
    }
    validate_recovery_artifact(&pending, false)?;
    let expected = fs::read_to_string(&pending).map_err(|e| AppError::io(&pending, e))?;
    let version = dir
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix('.'))
        .and_then(|s| s.rsplit_once(".retry-"))
        .ok_or_else(|| config_error("invalid quarantine name"))?
        .0;
    crate::manifest::validate_version(version)?;
    let parent = dir.parent().unwrap();
    let archive = parent.join(format!("{version}.app"));
    if artifact_exists(&archive.with_extension("committed"))? {
        return Err(config_error("cannot quarantine a committed archive"));
    }
    // A crash can occur on either side of either rename, including before its
    // directory sync. Only one copy of each artifact may exist at a time.
    for (from, to, bundle) in [
        (archive.clone(), dir.join("bundle.app"), true),
        (archive.with_extension("failed"), dir.join("failed"), false),
    ] {
        let moved = artifact_exists(&to)?;
        if moved == artifact_exists(&from)? {
            return Err(config_error("ambiguous quarantine artifact"));
        }
        let path = if moved { &to } else { &from };
        validate_recovery_artifact(path, bundle)?;
        if bundle {
            let verified = Bundle::open(path)?.verify(host_arch)?;
            if verified.manifest.version != version
                || verified_bundle_digest(&verified)? != expected
                || parent.file_name() != Some(std::ffi::OsStr::new(&verified.manifest.id))
            {
                return Err(config_error("quarantine identity mismatch"));
            }
        }
        if moved {
            if bundle {
                make_tree_read_only(&to)?;
                verify_installed_modes(&to)?;
            }
            sync_move_parents(&from, &to)?;
        } else if bundle {
            move_bundle(&from, &to)?;
        } else {
            rename_durable(&from, &to)?;
        }
    }
    remove_durable(&pending)
}

fn commit_archive(path: &Path, digest: &str) -> Result<(), AppError> {
    make_tree_read_only(path)?;
    verify_installed_modes(path)?;
    write_durable(&path.with_extension("committed"), digest.as_bytes())?;
    remove_durable(&path.with_extension("failed"))
}

fn committed_digest(path: &Path, bundle: &VerifiedBundle) -> Result<Option<String>, AppError> {
    let marker = path.with_extension("committed");
    match fs::symlink_metadata(&marker) {
        Ok(metadata) if metadata.is_file() && metadata.len() == 71 => {}
        Ok(_) => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::io(&marker, e)),
    }
    let marker_bytes = fs::read(&marker).map_err(|e| AppError::io(&marker, e))?;
    let digest = verified_bundle_digest(bundle)?;
    Ok((marker_bytes == digest.as_bytes()).then_some(digest))
}

fn allow_bundle_move(from: &Path) -> Result<(), AppError> {
    validate_recovery_artifact(from, true)?;
    // A directory move across parents may require permission to update `..`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(from, fs::Permissions::from_mode(0o755))
            .map_err(|e| AppError::io(from, e))?;
    }
    Ok(())
}

fn move_bundle(from: &Path, to: &Path) -> Result<(), AppError> {
    allow_bundle_move(from)?;
    if let Err(error) = fs::rename(from, to) {
        make_tree_read_only(from)?;
        return Err(AppError::io(from, error));
    }
    make_tree_read_only(to)?;
    sync_move_parents(from, to)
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

fn create_private_directory(path: &Path) -> Result<(), AppError> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|e| AppError::io(path, e))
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

// Config, cache and logs may each be on a separate mount. Their private
// siblings are derived from the managed layout, never from journal input.
fn removal_stage(transaction: &Path, name: &str, source: &Path) -> PathBuf {
    if matches!(name, "config" | "cache" | "log") {
        source.with_file_name(transaction.file_name().unwrap())
    } else {
        transaction.join(name)
    }
}

fn cleanup_local_removal(paths: &AppPaths) -> Result<(), AppError> {
    let id = paths.data.file_name().unwrap().to_string_lossy();
    for path in [
        paths.config.with_file_name(format!(".{id}.removing")),
        paths.cache.with_file_name(format!(".{id}.removing")),
        paths.log.with_file_name(format!(".{id}.removing")),
        paths.runtime.clone(),
    ] {
        if artifact_exists(&path)? {
            validate_recovery_artifact(&path, true)?;
            // Do not recursively chmod service-owned files or follow symlinks.
            fs::remove_dir_all(&path).map_err(|e| AppError::io(&path, e))?;
            sync_directory(path.parent().unwrap())?;
        }
    }
    Ok(())
}

// Archive contents, commit markers and failed versions move as one tree.
// Persistent application data stays in place.
fn removal_artifacts<'a>(paths: &'a AppPaths, versions: &'a Path) -> [(&'static str, &'a Path); 6] {
    [
        ("bundle", &paths.bundle),
        ("config", &paths.config),
        ("cache", &paths.cache),
        ("log", &paths.log),
        ("runtime", &paths.runtime),
        ("versions", versions),
    ]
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
        if destination.file_name().is_some_and(|name| name == "bundle") {
            move_bundle(destination, source)?;
        } else {
            fs::rename(destination, source).map_err(|error| AppError::io(source, error))?;
        }
        sync_directory(source.parent().expect("managed artifact has a parent"))?;
        sync_directory(
            destination
                .parent()
                .expect("transaction artifact has a parent"),
        )?;
    }
    Ok(())
}

fn config_error(reason: &str) -> AppError {
    AppError::InvalidField {
        field: "service_config".into(),
        reason: reason.into(),
    }
}

// systemd reads EnvironmentFile as the manager. Its containing directories
// must not let a service replace a file even when the file itself is private.
fn validate_manager_config(root: &Path, config: &Path, installed: bool) -> Result<bool, AppError> {
    let mut current = root.to_owned();
    for component in config
        .strip_prefix(root)
        .map_err(|_| config_error("outside manager root"))?
    {
        current.push(component);
        if !artifact_exists(&current)? {
            if installed {
                return Err(AppError::NotDirectory(current));
            }
            return Ok(false);
        }
        let metadata = DirectoryMetadata::capture(&current)?;
        #[cfg(unix)]
        {
            let manager = unsafe { libc::geteuid() };
            if (metadata.uid != manager && metadata.uid != 0)
                || metadata.mode & 0o022 != 0
                || (current == config
                    && (metadata.uid != manager || (installed && metadata.mode != 0o700)))
            {
                return Err(config_error(
                    "configuration must be controlled by the manager",
                ));
            }
        }
    }
    let env = config.join("service.env");
    if !artifact_exists(&env)? && !installed {
        return Ok(false);
    }
    manager_file(&env)?;
    Ok(true)
}

fn manager_file(path: &Path) -> Result<fs::Metadata, AppError> {
    let metadata = fs::symlink_metadata(path).map_err(|e| AppError::io(path, e))?;
    if !metadata.is_file() {
        return Err(config_error("expected a regular configuration file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(config_error(
                "configuration file must be private and manager-owned",
            ));
        }
    }
    Ok(metadata)
}

fn create_environment_file(config: &Path) -> Result<(), AppError> {
    let path = config.join("service.env");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(|e| AppError::io(&path, e))?;
    file.sync_all().map_err(|e| AppError::io(&path, e))?;
    sync_directory(config)
}

#[cfg(unix)]
fn validate_service_groups(
    primary: u32,
    explicit: Option<u32>,
    groups: &[u32],
) -> Result<(), AppError> {
    if primary == 0
        || explicit.is_some_and(|gid| gid != primary)
        || groups.is_empty()
        || groups.iter().any(|gid| *gid != primary)
    {
        return Err(config_error(
            "a service needs a non-root primary group and no additional memberships",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn group_id(name: &str) -> Result<u32, AppError> {
    if let Ok(gid) = name.parse::<u32>() {
        return Ok(gid);
    }
    let name = std::ffi::CString::new(name).map_err(|_| config_error("invalid group"))?;
    let mut storage = vec![0u8; 16384];
    let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result = std::ptr::null_mut();
    // NSS writes into the caller-owned group and storage until this call returns.
    let status = unsafe {
        libc::getgrnam_r(
            name.as_ptr(),
            group.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(config_error("unknown service group"));
    }
    Ok(unsafe { group.assume_init() }.gr_gid)
}

#[cfg(unix)]
fn account_groups(user: &std::ffi::CStr, primary: u32) -> Result<Vec<u32>, AppError> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        // Darwin uses signed int for gids in getgrouplist. Reject overflow,
        // lookup errors and truncated results rather than trusting a subset.
        let mut groups = [0; 64];
        let mut count = groups.len() as libc::c_int;
        let primary = primary
            .try_into()
            .map_err(|_| config_error("invalid primary group"))?;
        let result =
            unsafe { libc::getgrouplist(user.as_ptr(), primary, groups.as_mut_ptr(), &mut count) };
        if result < 0 || count <= 0 || count as usize > groups.len() {
            return Err(config_error("cannot determine all service groups"));
        }
        Ok(groups[..count as usize]
            .iter()
            .map(|&gid| gid as u32)
            .collect())
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = (user, primary);
        Err(config_error("cannot check service groups on this platform"))
    }
}

#[cfg(unix)]
fn service_owner(manifest: &crate::manifest::AppManifest) -> Result<(u32, u32), AppError> {
    let service_user = manifest.services.first().and_then(|service| {
        service
            .properties
            .get("user")
            .or_else(|| service.properties.get("User"))
            .and_then(|value| value.as_string())
    });
    let service_user =
        service_user.or_else(|| (!manifest.services.is_empty()).then_some("rongos-agent"));
    let manager = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
    let Some(user) = service_user else {
        return Ok(manager);
    };
    let user = std::ffi::CString::new(user).map_err(|_| config_error("invalid account"))?;
    let mut storage = vec![0u8; 16384];
    let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();
    // getpwnam_r writes the caller's passwd buffer; copy only the numeric IDs.
    let status = unsafe {
        libc::getpwnam_r(
            user.as_ptr(),
            passwd.as_mut_ptr(),
            storage.as_mut_ptr().cast(),
            storage.len(),
            &mut result,
        )
    };
    if status != 0 || result.is_null() {
        return Err(config_error("service account is not provisioned"));
    }
    let passwd = unsafe { passwd.assume_init() };
    if passwd.pw_uid == 0 || passwd.pw_uid == manager.0 {
        return Err(config_error(
            "service identity must differ from the manager and root",
        ));
    }
    let groups = account_groups(&user, passwd.pw_gid)?;
    for service in &manifest.services {
        let explicit = service
            .properties
            .get("group")
            .or_else(|| service.properties.get("Group"))
            .and_then(|value| value.as_string())
            .map(group_id)
            .transpose()?;
        validate_service_groups(passwd.pw_gid, explicit, &groups)?;
    }
    Ok((passwd.pw_uid, passwd.pw_gid))
}

enum DirectoryAction<'a> {
    Verify,
    Install(&'a InstallJournal),
    Version(&'a VersionJournal),
}

impl Lifecycle {
    // /run is disposable. Recreate only absent directories beneath trusted
    // parents, never repair existing ownership or follow links on verification.
    fn provision_runtime(
        &self,
        paths: &AppPaths,
        manifest: &crate::manifest::AppManifest,
    ) -> Result<(), AppError> {
        validate_mutable_paths(&self.root, paths)?;
        #[cfg(unix)]
        let manager = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
        let mut parent = self.root.clone();
        for component in ["run", "rongos", "apps"] {
            parent.push(component);
            if !artifact_exists(&parent)? {
                fs::create_dir(&parent).map_err(|e| AppError::io(&parent, e))?;
                sync_directory(parent.parent().unwrap())?;
            }
            let metadata = DirectoryMetadata::capture(&parent)?;
            #[cfg(unix)]
            if (metadata.uid != manager.0 && metadata.uid != 0) || metadata.mode & 0o022 != 0 {
                return Err(config_error("untrusted runtime parent"));
            }
        }
        if artifact_exists(&paths.runtime)? {
            return Ok(());
        }
        #[cfg(unix)]
        let owner = (self.resolve_owner)(manifest)?;
        create_private_directory(&paths.runtime)?;
        #[cfg(unix)]
        DirectoryMetadata::capture(&paths.runtime)?
            .installed("runtime", owner, manager)?
            .restore(&paths.runtime)?;
        sync_directory(&parent)?;
        Ok(())
    }

    // Only a durable journal authorizes mutations. Doctor and enable only verify.
    fn check_mutable_directories(
        &self,
        paths: &AppPaths,
        manifest: &crate::manifest::AppManifest,
        action: DirectoryAction<'_>,
    ) -> Result<(), AppError> {
        #[cfg(unix)]
        let owner = (self.resolve_owner)(manifest)?;
        #[cfg(not(unix))]
        if !manifest.services.is_empty() {
            return Err(config_error("service ownership is unavailable"));
        }
        #[cfg(unix)]
        let manager = (unsafe { libc::geteuid() }, unsafe { libc::getegid() });
        self.provision_runtime(paths, manifest)?;
        let mut targets = Vec::new();
        for (key, path) in mutable_directories(paths) {
            let actual = DirectoryMetadata::capture(path)?;
            #[cfg(unix)]
            let expected = {
                let snapshot = match action {
                    _ if key == "runtime" => None,
                    DirectoryAction::Install(journal) => journal
                        .original_metadata
                        .get(key)
                        .or_else(|| journal.created_metadata.get(key)),
                    DirectoryAction::Version(journal) if key != "config" => journal
                        .original_metadata
                        .as_ref()
                        .map(|original| {
                            original.get(key).ok_or_else(|| {
                                config_error("incomplete version directory snapshot")
                            })
                        })
                        .transpose()?,
                    _ => None,
                };
                if let Some(saved) = snapshot {
                    if (saved.dev, saved.ino) != (actual.dev, actual.ino) {
                        return Err(config_error(
                            "refusing to change a replaced application directory",
                        ));
                    }
                }
                actual.installed(key, owner, manager)?
            };
            #[cfg(not(unix))]
            let expected = {
                let mut target = actual;
                target.readonly = false;
                target
            };
            targets.push((key, path, expected));
        }
        for (key, path, expected) in &targets {
            match action {
                DirectoryAction::Install(_) => expected.restore(path)?,
                DirectoryAction::Version(journal)
                    if *key != "config" && journal.original_metadata.is_some() =>
                {
                    expected.restore(path)?
                }
                _ => {}
            }
        }
        // Recheck the entire set after the last mutation, before publishing the
        // registry or retiring a committed journal. Doctor only runs this check.
        for (key, path, expected) in targets {
            if DirectoryMetadata::capture(path)? != expected {
                return Err(AppError::InvalidField {
                    field: format!("{key}_path"),
                    reason: "unexpected application directory owner, group or mode".into(),
                });
            }
        }
        Ok(())
    }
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
    seal_tree(root, &sync_bundle_entry)
}

fn sync_bundle_entry(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .and_then(|entry| entry.sync_all())
            .map_err(|error| AppError::io(path, error))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn seal_tree(root: &Path, sync: &impl Fn(&Path) -> Result<(), AppError>) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| AppError::io(root, source))?;
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(AppError::UnsafePath {
            field: "Bundle".into(),
            path: root.to_string_lossy().into_owned(),
        });
    }
    let mut permissions = metadata.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(if metadata.is_dir() || permissions.mode() & 0o111 != 0 {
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
            let child = entry.map_err(|source| AppError::io(root, source))?;
            seal_tree(&child.path(), sync)?;
        }
    }
    // A parent-directory sync cannot substitute for syncing file mode changes.
    // Finish children before publishing their directory, including on replay.
    sync(root)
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
    signature: Option<&crate::manifest::AppSignature>,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn source_bundle() -> (PathBuf, PathBuf) {
        static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "rongos-copy-{}-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let input = root.join("source.app");
        fs::create_dir_all(input.join("Contents/MacOS")).unwrap();
        let executable = input.join("Contents/MacOS/app");
        fs::write(&executable, b"unchanged").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(
            input.join("Contents/Info.plist"),
            r#"<?xml version="1.0"?><plist version="1.0"><dict>
        <key>CFBundleIdentifier</key><string>org.example.copy</string>
        <key>CFBundleName</key><string>Copy</string>
        <key>CFBundleVersion</key><string>1.0.0</string>
        <key>CFBundlePackageType</key><string>APPL</string>
        <key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>
        <key>RongOSArchitectures</key><array><string>aarch64</string></array>
        <key>RongOSCapabilities</key><array/></dict></plist>"#,
        )
        .unwrap();
        (root, input)
    }

    #[cfg(unix)]
    fn service_transition() -> (PathBuf, Lifecycle, AppRecord, PathBuf) {
        let (root, input) = source_bundle();
        let mut lifecycle = Lifecycle::with_host_arch(&root, "aarch64");
        // Exercise filesystem and journal operations without requiring host NSS
        // entries. A privileged runner can also exercise a real UID/GID change.
        lifecycle.resolve_owner = |manifest| {
            if manifest.services.is_empty() {
                return service_owner(manifest);
            }
            let uid = unsafe { libc::geteuid() };
            if uid == 0 {
                return Ok((701, 702));
            }
            // An unprivileged process can chgrp to one of its own groups.
            let gid = unsafe { libc::getegid() };
            let mut groups = [0; 64];
            let count = unsafe { libc::getgroups(groups.len() as _, groups.as_mut_ptr()) };
            let alternate = groups[..count.max(0) as usize]
                .iter()
                .copied()
                .find(|&group| group != 0 && group != gid);
            Ok((uid, alternate.unwrap_or(gid)))
        };
        let id = lifecycle.register(&input).unwrap().app_id;
        lifecycle.install(&id).unwrap();
        let old = lifecycle.record(&id).unwrap();
        let info = input.join("Contents/Info.plist");
        let xml = fs::read_to_string(&info).unwrap().replace("1.0.0", "2.0.0");
        fs::write(
            &info,
            xml.replace(
                "</dict>",
                r#"
            <key>RongOSHealthCheck</key><string>service_declared</string>
            <key>RongOSServices</key><array><dict><key>Name</key><string>worker</string>
            <key>Executable</key><string>app</string></dict></array></dict>"#,
            ),
        )
        .unwrap();
        (root, lifecycle, old, input)
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_rollback_cannot_replace_an_authorized_launch_source() {
        use sha2::{Digest, Sha256};
        let (root, lifecycle, old, next) = service_transition();
        fs::write(next.join("Contents/MacOS/app"), b"new payload").unwrap();
        lifecycle.upgrade(&next).unwrap();
        lifecycle.enable(&old.app_id).unwrap();
        let current = lifecycle.record(&old.app_id).unwrap();
        let unit = fs::read_to_string(old.config_path.join(".generated/worker.service")).unwrap();
        let source = unit
            .lines()
            .filter_map(|s| s.strip_prefix("BindReadOnlyPaths="))
            .find_map(|s| s.split_once(':'))
            .unwrap()
            .0;
        let hash = format!("{:x}", Sha256::digest(unit.as_bytes()));
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                lifecycle
                    .check_service(&old.app_id, "worker", &current.digest, &hash)
                    .unwrap();
                barrier.wait(); // authorization returned; systemd has not mounted the source yet
                barrier.wait();
                assert_eq!(
                    fs::read(Path::new(source).join("Contents/MacOS/app")).unwrap(),
                    b"new payload"
                );
            });
            barrier.wait();
            lifecycle.rollback(&old.app_id).unwrap();
            barrier.wait();
        });
        assert!(lifecycle
            .check_service(&old.app_id, "worker", &current.digest, &hash)
            .is_err());
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn published_service_is_bound_to_the_committed_version_and_declaration() {
        use sha2::{Digest, Sha256};
        let (root, lifecycle, old, next) = service_transition();
        lifecycle.upgrade(&next).unwrap();
        lifecycle.enable(&old.app_id).unwrap();
        let current = lifecycle.record(&old.app_id).unwrap();
        let bytes = fs::read(old.config_path.join(".generated/worker.service")).unwrap();
        let hash = format!("{:x}", Sha256::digest(bytes));
        let check = |name: &str, digest: &str, declaration: &str| {
            lifecycle.check_service(&old.app_id, name, digest, declaration)
        };
        check("worker", &current.digest, &hash).unwrap();
        assert!(check("other", &current.digest, &hash).is_err());
        assert!(check("worker", &old.digest, &hash).is_err());
        assert!(check("worker", &current.digest, "stale").is_err());
        lifecycle.rollback(&old.app_id).unwrap();
        assert!(check("worker", &current.digest, &hash).is_err());
        assert!(check("worker", &old.digest, &hash).is_err());
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn disabled_service_transitions_can_enable_in_both_directions() {
        use std::os::unix::fs::PermissionsExt;
        let (root, lifecycle, old, next) = service_transition();
        for (version, service) in [("2.0.0", true), ("3.0.0", false), ("2.0.0", true)] {
            fs::set_permissions(&old.data_path, fs::Permissions::from_mode(0o750)).unwrap();
            if version == "3.0.0" {
                let info = next.join("Contents/Info.plist");
                let xml = fs::read_to_string(&info).unwrap();
                let plain = xml
                    .split("<key>RongOSHealthCheck")
                    .next()
                    .unwrap()
                    .replace("2.0.0", version);
                fs::write(info, format!("{plain}</dict></plist>")).unwrap();
                lifecycle.upgrade(&next).unwrap();
            } else if lifecycle.record(&old.app_id).unwrap().version == "1.0.0" {
                lifecycle.upgrade(&next).unwrap();
            } else {
                lifecycle.rollback(&old.app_id).unwrap();
            }
            let current = lifecycle.record(&old.app_id).unwrap();
            assert_eq!(current.version, version);
            assert!(!current.enabled);
            assert_eq!(
                old.config_path.join(".generated/worker.service").exists(),
                service
            );
            lifecycle.enable(&old.app_id).unwrap();
            lifecycle.doctor(&old.app_id).unwrap();
            lifecycle.disable(&old.app_id).unwrap();
        }
        lifecycle.rollback(&old.app_id).unwrap();
        assert_eq!(lifecycle.record(&old.app_id).unwrap().version, "3.0.0");
        lifecycle.enable(&old.app_id).unwrap();
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn interrupted_version_restores_metadata_and_rejects_a_replaced_directory() {
        use std::os::unix::fs::PermissionsExt;
        let (root, lifecycle, old, next) = service_transition();
        let paths = paths_for_record(&old);
        fs::set_permissions(&paths.data, fs::Permissions::from_mode(0o750)).unwrap();
        let original = version_directory_snapshot(&paths).unwrap();
        let journal_path = lifecycle.version_journal_path(&old.app_id);
        let mut journal = VersionJournal {
            record: old.clone(),
            phase: String::new(),
            current_bundle: paths.bundle.clone(),
            old_archive: lifecycle.version_root(&old.app_id).join("1.0.0.app"),
            incoming_archive: None,
            incoming_archive_preexisting: false,
            config_path: paths.config.join(".generated"),
            config_backup: paths.config.join(".generated.previous"),
            config_had_previous: true,
            original_metadata: Some(original.clone()),
        };
        journal.persist(&journal_path, "config_switched").unwrap();
        let selected = lifecycle.verify_path(&next).unwrap();
        lifecycle
            .check_mutable_directories(
                &paths,
                &selected.manifest,
                DirectoryAction::Version(&journal),
            )
            .unwrap();
        assert_ne!(version_directory_snapshot(&paths).unwrap(), original);
        let saved = root.join("saved-data");
        fs::rename(&paths.data, &saved).unwrap();
        fs::create_dir(&paths.data).unwrap();
        assert!(lifecycle.list().is_err());
        assert!(journal_path.exists());
        fs::remove_dir(&paths.data).unwrap();
        fs::rename(saved, &paths.data).unwrap();
        fs::rename(&paths.runtime, root.join("prior-run")).unwrap();
        create_private_directory(&paths.runtime).unwrap();
        assert_eq!(lifecycle.record(&old.app_id).unwrap(), old);
        assert_eq!(version_directory_snapshot(&paths).unwrap(), original);
        let runtime = DirectoryMetadata::capture(&paths.runtime).unwrap();
        let prior = DirectoryMetadata::capture(&root.join("prior-run")).unwrap();
        assert_ne!(runtime.ino, prior.ino);
        assert_eq!(runtime.mode, 0o700);
        assert_eq!(runtime.uid, unsafe { libc::geteuid() });
        assert!(!journal_path.exists());
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn committed_version_recovery_checks_unit_bytes_before_discarding_backup() {
        use std::os::unix::fs::PermissionsExt;
        let (root, lifecycle, old, next) = service_transition();
        let original = version_directory_snapshot(&paths_for_record(&old)).unwrap();
        lifecycle.upgrade(&next).unwrap();
        fs::set_permissions(&old.cache_path, fs::Permissions::from_mode(0o755)).unwrap();
        let generated = old.config_path.join(".generated");
        let unit = generated.join("worker.service");
        let expected = fs::read(&unit).unwrap();
        assert!(!expected.is_empty());
        assert_eq!(fs::read_dir(&generated).unwrap().count(), 1);
        let backup = old.config_path.join(".generated.previous");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("old.service"), b"keep").unwrap();
        let journal = root.join("Applications/.rongos-transactions/version-org.example.copy.json");
        let versions = root.join("Applications/.rongos-versions/org.example.copy");
        fs::write(&journal, serde_json::json!({
            "original_metadata": original,
            "record": &old, "phase":"config_switched", "incoming_archive":versions.join("2.0.0.app"),
            "old_archive":versions.join("1.0.0.app"), "current_bundle":&old.bundle_path,
            "config_path":&generated, "config_backup":&backup,"config_had_previous":true
        }).to_string()).unwrap();
        fs::write(&unit, b"truncated").unwrap();
        assert!(lifecycle.list().is_err());
        assert_eq!(fs::read(backup.join("old.service")).unwrap(), b"keep");
        assert!(journal.is_file());
        fs::write(&unit, &expected).unwrap();
        assert_eq!(lifecycle.record(&old.app_id).unwrap().version, "2.0.0");
        assert!(!journal.exists() && !backup.exists());
        assert_eq!(fs::read(unit).unwrap(), expected);
        lifecycle.enable(&old.app_id).unwrap();
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn doctor_rejects_missing_extra_and_altered_generated_units_before_health() {
        let (root, lifecycle, record, next) = service_transition();
        lifecycle.upgrade(&next).unwrap();
        let check = || lifecycle.doctor(&record.app_id).unwrap_err();
        let health = record.log_path.join("health-2.0.0.log");
        fs::remove_file(&health).unwrap();
        let dir = record.config_path.join(".generated");
        let unit = dir.join("worker.service");
        let bytes = fs::read(&unit).unwrap();
        fs::write(&unit, vec![b'x'; bytes.len()]).unwrap();
        assert!(
            matches!(check(), AppError::InvalidField {field, ..} if field == "generated_config")
        );
        fs::remove_file(&unit).unwrap();
        assert!(
            matches!(check(), AppError::InvalidField {field, ..} if field == "generated_config")
        );
        fs::remove_dir(&dir).unwrap();
        assert!(matches!(check(), AppError::Io {path, ..} if path == dir));
        fs::create_dir(&dir).unwrap();
        fs::write(&unit, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&unit, fs::Permissions::from_mode(0o600)).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(
                matches!(check(), AppError::InvalidField {field, ..} if field == "service_config")
            );
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&unit, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(
                matches!(check(), AppError::InvalidField {field, ..} if field == "service_config")
            );
            fs::set_permissions(&unit, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(dir.join("extra.service"), b"unexpected").unwrap();
        assert!(
            matches!(check(), AppError::InvalidField {field, ..} if field == "generated_config")
        );
        assert!(!health.exists());
        fs::remove_file(dir.join("extra.service")).unwrap();
        lifecycle.doctor(&record.app_id).unwrap();
        assert!(health.exists());
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn backup_cleanup_reports_parent_sync_failure_after_removing_the_directory() {
        use std::os::unix::fs::PermissionsExt;
        let (root, _) = source_bundle();
        let config = root.join("config");
        let backup = config.join(".generated.previous");
        fs::create_dir_all(&backup).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o300)).unwrap();
        let can_open = fs::File::open(&config).is_ok();
        let result = remove_durable(&backup);
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!backup.exists());
        if can_open {
            result.unwrap();
        } else {
            assert!(matches!(result,Err(AppError::Io{path,..}) if path == config));
        }
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn service_groups_must_be_nonzero_and_isolated() {
        assert!(validate_service_groups(0, None, &[0]).is_err());
        assert!(validate_service_groups(501, Some(0), &[501]).is_err());
        assert!(validate_service_groups(501, Some(502), &[501]).is_err());
        assert!(validate_service_groups(501, None, &[501, 0]).is_err());
        assert!(validate_service_groups(501, None, &[501, 42]).is_err());
        validate_service_groups(501, Some(501), &[501]).unwrap();
        validate_service_groups(501, None, &[501, 501]).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn installed_directory_owners_are_independent_of_rollback_metadata() {
        let manager = (501, 20);
        let service = (701, 702);
        let paths = AppPaths::for_id(Path::new("/"), "org.example.copy").unwrap();
        for (key, _) in mutable_directories(&paths) {
            let original = DirectoryMetadata {
                uid: if key == "config" { manager.0 } else { 601 },
                gid: 602,
                mode: 0o2750,
                dev: 3,
                ino: 42,
            };
            let rollback = original.clone();
            let target = original.installed(key, service, manager).unwrap();
            let owner = if key == "config" { manager } else { service };
            assert_eq!((target.uid, target.gid), owner);
            assert_eq!(target.mode, 0o700);
            assert_eq!((target.dev, target.ino), (3, 42));
            assert_eq!(original, rollback);
            assert_eq!(target.installed(key, service, manager).unwrap(), target);
            if key != "config" {
                assert!(target.installed("config", service, manager).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn directory_metadata_rejects_path_replacement_during_sync() {
        let (root, _) = source_bundle();
        let data = root.join("data");
        fs::create_dir(&data).unwrap();
        let mut expected = DirectoryMetadata::capture(&data).unwrap();
        expected.mode = 0o700;
        let result = expected.restore_with_sync(&data, |dir| {
            dir.sync_all()?;
            fs::rename(&data, root.join("old-data"))?;
            fs::create_dir(&data)?;
            fs::set_permissions(&data, dir.metadata()?.permissions())
        });
        remove_path(&root).unwrap();
        assert!(matches!(result, Err(AppError::InvalidField { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn metadata_restore_syncs_after_chmod_and_retries_sync_errors() {
        use std::os::unix::fs::MetadataExt;
        let (root, _) = source_bundle();
        let mut expected = DirectoryMetadata::capture(&root).unwrap();
        expected.mode = 0o700;
        let error = expected
            .restore_with_sync(&root, |dir| {
                assert_eq!(dir.metadata()?.mode() & 0o7777, 0o700);
                Err(std::io::Error::other("injected directory sync failure"))
            })
            .unwrap_err();
        assert!(matches!(error, AppError::Io { .. }));
        let retried = std::cell::Cell::new(false);
        expected
            .restore_with_sync(&root, |dir| {
                retried.set(true);
                dir.sync_all()
            })
            .unwrap();
        assert!(retried.get());
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn seal_syncs_normalized_files_before_directories_and_propagates_errors() {
        use std::os::unix::fs::PermissionsExt;
        let (root, input) = source_bundle();
        let synced = std::cell::RefCell::new(Vec::new());
        seal_tree(&input, &|path| {
            let mode = fs::symlink_metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o222, 0);
            sync_bundle_entry(path)?;
            synced.borrow_mut().push(path.to_owned());
            Ok(())
        })
        .unwrap();
        let synced = synced.into_inner();
        assert_eq!(synced.len(), 5);
        for path in &synced {
            if path != &input {
                let index = |entry: &Path| synced.iter().position(|p| p == entry).unwrap();
                assert!(index(path) < index(path.parent().unwrap()));
            }
        }
        verify_installed_modes(&input).unwrap();
        let result = seal_tree(&input, &|path| {
            if path.ends_with("Contents/MacOS/app") {
                return Err(AppError::io(path, std::io::Error::other("sync failed")));
            }
            Ok(())
        });
        assert!(
            matches!(result,Err(AppError::Io {path,..}) if path.ends_with("Contents/MacOS/app"))
        );
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn integrity_check_rejects_special_files_before_writing_success() {
        use std::os::unix::ffi::OsStrExt;
        let (root, input) = source_bundle();
        let mut manifest = Bundle::open(&input).unwrap().manifest().clone();
        manifest.health_check = Some("bundle_integrity".into());
        let fifo =
            std::ffi::CString::new(input.join("Contents/pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(health_check_at(&input, &manifest, &root, "1.0.0", "aarch64").is_err());
        assert!(!root.join("health-1.0.0.log").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn archive_removal_and_sibling_rename_report_directory_sync_failure() {
        use std::os::unix::fs::PermissionsExt;
        let (root, input) = source_bundle();
        let marker = root.join("old.committed");
        fs::write(&marker, b"committed").unwrap();
        let archive = root.join("incoming.app");
        let original = fs::metadata(&root).unwrap().permissions();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o300)).unwrap();
        let can_open = fs::File::open(&root).is_ok();
        let removed = remove_durable(&marker);
        let renamed = rename_durable(&input, &archive);
        fs::set_permissions(&root, original).unwrap();
        assert!(archive.is_dir() && !input.exists() && !marker.exists());
        for result in [removed, renamed] {
            if can_open {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(AppError::Io { path, .. }) if path == root));
            }
        }
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn cross_directory_bundle_move_syncs_both_parents() {
        use std::os::unix::fs::PermissionsExt;
        for block_source in [false, true] {
            let (root, input) = source_bundle();
            let versions = root.join("versions");
            fs::create_dir(&versions).unwrap();
            let target = versions.join("1.0.0.app");
            let blocked = if block_source { &root } else { &versions };
            let original = fs::metadata(blocked).unwrap().permissions();
            // Search/write allows the rename but not opening this directory for sync.
            fs::set_permissions(blocked, fs::Permissions::from_mode(0o300)).unwrap();
            let can_open = fs::File::open(blocked).is_ok();
            let result = move_bundle(&input, &target);
            fs::set_permissions(blocked, original).unwrap();
            assert!(target.is_dir() && !input.exists());
            if can_open {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(AppError::Io {path, ..}) if path == *blocked));
            }
            remove_path(&root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn removal_rename_failure_reseals_the_bundle_before_journal_cleanup() {
        use std::os::unix::fs::PermissionsExt;
        let (root, input) = source_bundle();
        let lifecycle = Lifecycle::with_host_arch(&root, "aarch64");
        let record = lifecycle.register(&input).unwrap();
        let transaction = root.join("Applications/.org.example.copy.removing");
        fs::create_dir(&transaction).unwrap();
        let journal = transaction.join("record.json");
        write_durable(&journal, b"pre_commit").unwrap();
        // A non-directory target forces rename(2) to fail even as root.
        fs::write(transaction.join("bundle"), b"block rename").unwrap();
        let result = lifecycle.finish_removal(record.clone(), transaction);
        assert!(matches!(result, Err(AppError::Io { .. })));
        // Inspect before any invocation can run recovery.
        for (name, expected) in [
            ("", 0o555),
            ("Contents", 0o555),
            ("Contents/MacOS/app", 0o555),
            ("Contents/Info.plist", 0o444),
        ] {
            assert_eq!(
                fs::metadata(record.bundle_path.join(name))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                expected,
                "{name}"
            );
        }
        assert_eq!(
            AppRegistry::load(&lifecycle.registry_path()).unwrap().apps[&record.app_id],
            record
        );
        remove_path(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn removal_reseal_failure_keeps_transaction_for_retry() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let (root, input) = source_bundle();
        let lifecycle = Lifecycle::with_host_arch(&root, "aarch64");
        let record = lifecycle.register(&input).unwrap();
        let transaction = root.join("Applications/.org.example.copy.removing");
        fs::create_dir(&transaction).unwrap();
        let journal = transaction.join("record.json");
        write_durable(
            &journal,
            &serde_json::to_vec(&RemovalJournal {
                local_staging: true,
                record: record.clone(),
                phase: "pre_commit".into(),
                moved: Some(Vec::new()),
            })
            .unwrap(),
        )
        .unwrap();
        let blocker = transaction.join("bundle");
        fs::write(&blocker, b"block rename").unwrap();
        let unsafe_leaf = record.bundle_path.join("dangling");
        fs::set_permissions(&record.bundle_path, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(root.join("missing"), &unsafe_leaf).unwrap();
        assert!(lifecycle
            .finish_removal(record.clone(), transaction.clone())
            .is_err());
        assert!(journal.is_file() && blocker.is_file());
        fs::set_permissions(&record.bundle_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(unsafe_leaf).unwrap();
        fs::remove_file(blocker).unwrap();
        lifecycle.verify(&record.app_id).unwrap();
        assert!(!transaction.exists());
        remove_path(&root).unwrap();
    }

    #[test]
    fn health_marker_update_survives_a_stale_temporary_file() {
        let (root, _) = source_bundle();
        let marker = root.join("stage.failed");
        write_durable(&marker, b"incomplete").unwrap();
        let previous = root.join("previous");
        fs::hard_link(&marker, &previous).unwrap();
        // Simulate stale files left by a process whose PID was reused.
        let sequence = NEXT_JOURNAL_ID.load(Ordering::Relaxed);
        for id in sequence..sequence + 32 {
            fs::write(
                root.join(format!(".stage.failed.tmp-{}-{id}", std::process::id())),
                b"other",
            )
            .unwrap();
        }
        write_durable(&marker, b"final diagnostic").unwrap();
        assert_eq!(fs::read(previous).unwrap(), b"incomplete");
        assert_eq!(fs::read(marker).unwrap(), b"final diagnostic");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_source_between_verification_and_copy_is_rejected() {
        let (root, input) = source_bundle();
        let resource = input.join("Contents/plugin");
        fs::write(&resource, b"original").unwrap();
        let lifecycle = Lifecycle::with_host_arch(&root, "aarch64");
        let verified = lifecycle.verify_path(&input).unwrap();
        let expected = verified_bundle_digest(&verified).unwrap();
        // Deterministically simulate the source changing after the input snapshot.
        fs::write(resource, b"changed").unwrap();
        let staged = root.join("copy.app");
        assert!(matches!(
            lifecycle.copy_verified(&verified, &expected, &staged),
            Err(AppError::DigestMismatch { .. })
        ));
        assert!(!staged.exists());
        fs::remove_dir_all(root).unwrap();
    }
}
