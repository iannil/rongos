use crate::error::AppError;
use crate::paths::validate_app_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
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
    pub architecture: String,
    pub enabled: bool,
    pub service_state: String,
    pub digest: String,
    pub signature_status: String,
    pub installed_at: u64,
    pub updated_at: u64,
    pub data_path: PathBuf,
    pub config_path: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRegistry {
    pub apps: BTreeMap<String, AppRecord>,
}

impl AppRegistry {
    pub fn load(path: &Path) -> Result<Self, AppError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default())
            }
            Err(source) => return Err(AppError::io(path, source)),
        };
        let registry =
            serde_json::from_slice::<Self>(&bytes).map_err(|source| AppError::RegistryParse {
                path: path.to_path_buf(),
                source,
            })?;
        for (app_id, record) in &registry.apps {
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
        }
        Ok(registry)
    }

    pub fn register(&mut self, record: AppRecord) -> Result<(), AppError> {
        validate_app_id(&record.app_id)?;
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
        if path.exists() {
            Self::load(path)?;
        }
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
    fs::rename(temp_path, path).map_err(|source| AppError::io(path, source))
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
