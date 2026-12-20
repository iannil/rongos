use crate::error::AppError;
use std::path::{Component, Path, PathBuf};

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
