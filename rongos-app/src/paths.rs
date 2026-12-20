use crate::error::AppError;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

// A dangling symlink is not a missing file. Check the leaf before opening it
// (in particular, never block on a FIFO) and check the opened inode as well.
pub(crate) fn single_link_leaf(path: &Path, field: &str) -> Result<Option<fs::Metadata>, AppError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::io(path, e)),
    };
    check_regular_file(&metadata, field)?;
    Ok(Some(metadata))
}

fn check_regular_file(metadata: &fs::Metadata, field: &str) -> Result<(), AppError> {
    #[cfg(unix)]
    let single_link = std::os::unix::fs::MetadataExt::nlink(metadata) == 1;
    #[cfg(not(unix))]
    let single_link = true;
    if !metadata.is_file() || !single_link {
        return Err(AppError::InvalidField {
            field: field.into(),
            reason: "expected a regular file with exactly one link".into(),
        });
    }
    Ok(())
}

pub(crate) fn read_single_link_file(
    path: &Path,
    field: &str,
    validate: impl Fn(&fs::Metadata) -> Result<(), AppError>,
) -> Result<Option<Vec<u8>>, AppError> {
    let Some(before) = single_link_leaf(path, field)? else {
        return Ok(None);
    };
    validate(&before)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path).map_err(|e| AppError::io(path, e))?;
    let opened = file.metadata().map_err(|e| AppError::io(path, e))?;
    check_regular_file(&opened, field)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (before.dev(), before.ino()) != (opened.dev(), opened.ino()) {
            return Err(AppError::InvalidField {
                field: field.into(),
                reason: "file changed during validation".into(),
            });
        }
    }
    validate(&opened)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| AppError::io(path, e))?;
    Ok(Some(bytes))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppPaths {
    pub bundle: PathBuf,
    pub data: PathBuf,
    pub config: PathBuf,
    pub cache: PathBuf,
    pub log: PathBuf,
    pub runtime: PathBuf,
}

impl AppPaths {
    pub fn for_id(root: &Path, app_id: &str) -> Result<Self, AppError> {
        validate_app_id(app_id)?;
        Ok(Self {
            bundle: root.join("Applications").join(format!("{app_id}.app")),
            data: root.join("var/lib/rongos/apps").join(app_id),
            config: root.join("etc/rongos/apps").join(app_id),
            cache: root.join("var/cache/rongos/apps").join(app_id),
            log: root.join("var/log/rongos/apps").join(app_id),
            runtime: root.join("run/rongos/apps").join(app_id),
        })
    }
}

pub(crate) fn validate_app_id(app_id: &str) -> Result<(), AppError> {
    if app_id.is_empty()
        || app_id == "."
        || app_id == ".."
        || app_id.starts_with('.')
        || app_id.ends_with('.')
        || app_id.chars().any(|character| {
            !(character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
        })
    {
        return Err(AppError::UnsafePath {
            field: "app_id".to_string(),
            path: app_id.to_string(),
        });
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelativePath(PathBuf);

impl RelativePath {
    pub fn parse(field: &str, value: &str) -> Result<Self, AppError> {
        let path = Path::new(value);
        if value.is_empty()
            || path.is_absolute()
            || path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(AppError::UnsafePath {
                field: field.to_string(),
                path: value.to_string(),
            });
        }
        Ok(Self(path.to_path_buf()))
    }

    pub fn as_path(&self) -> &Path {
        &self.0
    }

    pub fn into_path_buf(self) -> PathBuf {
        self.0
    }
}

impl AsRef<Path> for RelativePath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

pub(crate) fn ensure_inside(root: &Path, relative: &RelativePath) -> PathBuf {
    root.join(relative.as_path())
}
