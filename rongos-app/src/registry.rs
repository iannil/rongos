use crate::bundle::normalize_architecture;
use crate::error::AppError;
use crate::manifest::validate_version;
use crate::paths::{read_single_link_file, single_link_leaf, validate_app_id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(not(unix))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRecord {
    pub app_id: String,
    pub bundle_path: PathBuf,
    pub version: String,
    #[serde(
        serialize_with = "serialize_architecture",
        deserialize_with = "deserialize_architecture"
    )]
    pub architecture: String,
    pub enabled: bool,
    pub service_state: String,
    pub digest: String,
    pub signature_status: String,
    pub installed_at: u64,
    pub updated_at: u64,
    pub data_path: PathBuf,
    pub config_path: PathBuf,
    #[serde(default)]
    pub cache_path: PathBuf,
    #[serde(default)]
    pub log_path: PathBuf,
    #[serde(default)]
    pub runtime_path: PathBuf,
}

fn serialize_architecture<S: serde::Serializer>(
    arch: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(normalize_architecture(arch))
}

fn deserialize_architecture<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    Ok(normalize_architecture(&String::deserialize(deserializer)?).to_owned())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRegistry {
    pub apps: BTreeMap<String, AppRecord>,
    #[serde(skip)]
    root: Option<PathBuf>,
}

impl AppRegistry {
    pub fn load(path: &Path) -> Result<Self, AppError> {
        validate_registry_location(path)?;
        let root = registry_root(path);
        let Some(bytes) = read_single_link_file(path, "registry_path", |_| Ok(()))? else {
            return Ok(Self {
                apps: BTreeMap::new(),
                root: Some(root),
            });
        };
        let mut registry =
            serde_json::from_slice::<Self>(&bytes).map_err(|source| AppError::RegistryParse {
                path: path.to_path_buf(),
                source,
            })?;
        registry.root = Some(root.clone());
        migrate_missing_paths(&mut registry.apps, &root)?;
        validate_registry(&registry.apps, Some(&root))?;
        Ok(registry)
    }

    pub fn register(&mut self, mut record: AppRecord) -> Result<(), AppError> {
        validate_record(&record, self.root.as_deref())?;
        record.architecture = normalize_architecture(&record.architecture).to_owned();
        if self.apps.contains_key(&record.app_id) {
            return Err(AppError::Duplicate {
                kind: "app",
                name: record.app_id,
            });
        }
        self.apps.insert(record.app_id.clone(), record);
        Ok(())
    }

    pub fn set_enabled(&mut self, app_id: &str, enabled: bool) -> Result<(), AppError> {
        let record = self
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        record.enabled = enabled;
        Ok(())
    }

    pub fn set_current_version(&mut self, app_id: &str, version: &str) -> Result<(), AppError> {
        validate_version(version)?;
        let record = self
            .apps
            .get_mut(app_id)
            .ok_or_else(|| AppError::UnknownApp {
                app_id: app_id.to_string(),
            })?;
        record.version = version.to_string();
        Ok(())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), AppError> {
        // Load also validates the leaf, even if it is a dangling symlink.
        Self::load(path)?;
        let root = registry_root(path);
        validate_registry(&self.apps, Some(&root))?;
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|source| AppError::RegistrySerialize {
                path: path.to_path_buf(),
                source,
            })?;
        let temp_path = temporary_sibling(path);
        let result = write_and_rename(&temp_path, path, &bytes);
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }
}

fn migrate_missing_paths(
    apps: &mut BTreeMap<String, AppRecord>,
    root: &Path,
) -> Result<(), AppError> {
    for (app_id, record) in apps {
        let expected = crate::paths::AppPaths::for_id(root, app_id)?;
        if record.cache_path.as_os_str().is_empty() {
            record.cache_path = expected.cache;
        }
        if record.log_path.as_os_str().is_empty() {
            record.log_path = expected.log;
        }
        if record.runtime_path.as_os_str().is_empty() {
            record.runtime_path = expected.runtime;
        }
    }
    Ok(())
}

fn validate_registry(
    apps: &BTreeMap<String, AppRecord>,
    root: Option<&Path>,
) -> Result<(), AppError> {
    for (app_id, record) in apps {
        validate_app_id(app_id)?;
        if app_id != &record.app_id {
            return Err(AppError::InvalidField {
                field: "app_id".to_string(),
                reason: format!(
                    "registry key {app_id} does not match record id {}",
                    record.app_id
                ),
            });
        }
        validate_record(record, root)?;
    }
    Ok(())
}

fn validate_record(record: &AppRecord, root: Option<&Path>) -> Result<(), AppError> {
    validate_app_id(&record.app_id)?;
    validate_version(&record.version)?;
    let inferred_root;
    let root = match root {
        Some(root) => root,
        None => {
            inferred_root = root_from_suffix(
                &record.data_path,
                &Path::new("var/lib/rongos/apps").join(&record.app_id),
            )
            .ok_or_else(|| AppError::InvalidField {
                field: "data_path".to_string(),
                reason: "path is outside the derived application layout".to_string(),
            })?;
            &inferred_root
        }
    };
    let expected = crate::paths::AppPaths::for_id(root, &record.app_id)?;
    let paths = [
        ("bundle_path", &record.bundle_path, &expected.bundle),
        ("data_path", &record.data_path, &expected.data),
        ("config_path", &record.config_path, &expected.config),
        ("cache_path", &record.cache_path, &expected.cache),
        ("log_path", &record.log_path, &expected.log),
        ("runtime_path", &record.runtime_path, &expected.runtime),
    ];
    for (field, actual, expected) in paths {
        if actual != expected {
            return Err(AppError::InvalidField {
                field: field.to_string(),
                reason: format!("expected {expected:?}, got {actual:?}"),
            });
        }
    }
    for (index, (_, path, _)) in paths.iter().enumerate() {
        for (_, other, _) in paths.iter().skip(index + 1) {
            if path == other {
                return Err(AppError::InvalidField {
                    field: "application_paths".to_string(),
                    reason: "Bundle and mutable paths must be distinct".to_string(),
                });
            }
        }
    }
    Ok(())
}

fn validate_registry_location(path: &Path) -> Result<(), AppError> {
    if path
        .components()
        .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(AppError::InvalidField {
            field: "registry_path".into(),
            reason: "parent directory traversal is not allowed".into(),
        });
    }
    let root = registry_root(path);
    let mut current = path.parent();
    while let Some(directory) = current {
        match fs::symlink_metadata(directory) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                return Err(AppError::InvalidField {
                    field: "registry_path".to_string(),
                    reason: "registry path ancestors must be real directories".to_string(),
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

fn registry_root(path: &Path) -> PathBuf {
    let standard_suffix = Path::new("var/lib/rongos/apps/registry.json");
    root_from_suffix(path, standard_suffix)
        .unwrap_or_else(|| path.parent().unwrap_or_else(|| Path::new("")).to_path_buf())
}

fn root_from_suffix(path: &Path, suffix: &Path) -> Option<PathBuf> {
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::Prefix(_)
        )
    }) || !path.ends_with(suffix)
    {
        return None;
    }
    let path_components: Vec<_> = path.components().collect();
    let suffix_components: Vec<_> = suffix.components().collect();
    if path_components.len() < suffix_components.len() {
        return None;
    }
    let mut root = PathBuf::new();
    for component in &path_components[..path_components.len() - suffix_components.len()] {
        root.push(component.as_os_str());
    }
    Some(root)
}

fn temporary_sibling(path: &Path) -> PathBuf {
    let sequence = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("registry");
    path.with_file_name(format!(
        ".{file_name}.tmp-{}-{timestamp}-{sequence}",
        std::process::id()
    ))
}

fn write_and_rename(temp_path: &Path, path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(temp_path)
        .map_err(|source| AppError::io(temp_path, source))?;
    #[cfg(not(unix))]
    set_private_permissions(&file, temp_path)?;
    file.write_all(bytes)
        .map_err(|source| AppError::io(temp_path, source))?;
    file.sync_all()
        .map_err(|source| AppError::io(temp_path, source))?;
    drop(file);
    validate_registry_location(path)?;
    single_link_leaf(path, "registry_path")?;
    fs::rename(temp_path, path).map_err(|source| AppError::io(path, source))?;
    sync_registry_parent(path)
}

pub(crate) fn sync_registry_parent(path: &Path) -> Result<(), AppError> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|source| AppError::RegistrySync {
                path: parent.to_path_buf(),
                source,
            })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_permissions(file: &File, path: &Path) -> Result<(), AppError> {
    let mut permissions = file
        .metadata()
        .map_err(|source| AppError::io(path, source))?
        .permissions();
    permissions.set_readonly(false);
    fs::set_permissions(path, permissions).map_err(|source| AppError::io(path, source))
}
