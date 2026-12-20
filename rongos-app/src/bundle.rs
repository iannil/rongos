use crate::error::AppError;
use crate::manifest::{AppManifest, ContentDigest};
use crate::paths::{ensure_inside, RelativePath};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Bundle {
    root: PathBuf,
    manifest: AppManifest,
}

#[derive(Debug)]
pub struct VerifiedBundle {
    pub root: PathBuf,
    pub manifest: AppManifest,
    pub executable: PathBuf,
}

impl Bundle {
    pub fn open(path: &Path) -> Result<Self, AppError> {
        let metadata = fs::symlink_metadata(path).map_err(|source| AppError::io(path, source))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(AppError::InvalidBundleExtension(path.to_path_buf()));
        }
        let root = fs::canonicalize(path).map_err(|source| AppError::io(path, source))?;
        let metadata = fs::metadata(&root).map_err(|source| AppError::io(&root, source))?;
        if !metadata.is_dir() {
            return Err(AppError::NotDirectory(root));
        }
        if root.extension().and_then(|extension| extension.to_str()) != Some("app") {
            return Err(AppError::InvalidBundleExtension(root));
        }
        let manifest_path = root.join("Contents/Info.plist");
        let manifest_metadata = fs::symlink_metadata(&manifest_path)
            .map_err(|source| AppError::io(&manifest_path, source))?;
        if manifest_metadata.file_type().is_symlink() || !manifest_metadata.is_file() {
            return Err(AppError::MissingDeclaredFile {
                path: "Contents/Info.plist".to_string(),
            });
        }
        let resolved_manifest = fs::canonicalize(&manifest_path)
            .map_err(|source| AppError::io(&manifest_path, source))?;
        if !resolved_manifest.starts_with(&root) {
            return Err(AppError::UnsafePath {
                field: "Contents/Info.plist".to_string(),
                path: manifest_path.to_string_lossy().into_owned(),
            });
        }
        let manifest = AppManifest::from_plist(&resolved_manifest)?;
        validate_bundle_tree(&root)?;
        let bundle = Self { root, manifest };
        bundle.executable_path()?;
        Ok(bundle)
    }

    pub fn manifest(&self) -> &AppManifest {
        &self.manifest
    }

    pub fn content_digest(&self) -> Result<String, AppError> {
        let mut files = Vec::new();
        visit_regular_files(&self.root, &mut |file| files.push(file))?;
        files.sort_unstable_by(|a, b| digest_path_bytes(a).cmp(digest_path_bytes(b)));
        let mut hasher = Sha256::new();
        for file in files {
            let relative = file.strip_prefix(&self.root).expect("visited Bundle child");
            hasher.update(digest_path_bytes(relative));
            hasher.update([0]);
            let bytes = fs::read(&file).map_err(|source| AppError::io(&file, source))?;
            hasher.update(bytes);
            hasher.update([0]);
        }
        Ok(format!(
            "sha256:{}",
            hasher
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ))
    }

    pub fn executable_path(&self) -> Result<PathBuf, AppError> {
        Self::resolve_executable_path(&self.root, &self.manifest.main_executable)
    }

    pub fn declared_executable_path(root: &Path, declared: &str) -> Result<PathBuf, AppError> {
        let declared = RelativePath::parse("RongOSMainExecutable", declared)?;
        let components: Vec<_> = declared.as_path().components().collect();
        let entry = match components.as_slice() {
            [std::path::Component::Normal(contents), std::path::Component::Normal(macos), std::path::Component::Normal(entry)]
                if *contents == std::ffi::OsStr::new("Contents")
                    && *macos == std::ffi::OsStr::new("MacOS") =>
            {
                entry
            }
            [std::path::Component::Normal(entry)] => entry,
            _ => {
                return Err(AppError::UnsafePath {
                    field: "RongOSMainExecutable".to_string(),
                    path: declared.as_path().to_string_lossy().into_owned(),
                })
            }
        };
        let relative = Path::new("Contents/MacOS").join(entry);
        Ok(ensure_inside(
            root,
            &RelativePath::parse("executable", &relative.to_string_lossy())?,
        ))
    }

    pub fn resolve_executable_path(root: &Path, declared: &str) -> Result<PathBuf, AppError> {
        let root = fs::canonicalize(root).map_err(|source| AppError::io(root, source))?;
        let path = Self::declared_executable_path(&root, declared)?;
        let metadata = fs::symlink_metadata(&path).map_err(|source| AppError::io(&path, source))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(AppError::MissingExecutable { path });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(AppError::InvalidField {
                    field: "RongOSMainExecutable".to_string(),
                    reason: "executable must have an execute bit".to_string(),
                });
            }
        }
        let resolved = fs::canonicalize(&path).map_err(|source| AppError::io(&path, source))?;
        if !resolved.starts_with(&root) {
            return Err(AppError::UnsafePath {
                field: "RongOSMainExecutable".to_string(),
                path: declared.to_string(),
            });
        }
        Ok(resolved)
    }

    pub fn verify(&self, host_arch: &str) -> Result<VerifiedBundle, AppError> {
        if !architecture_matches(&self.manifest.architectures, host_arch) {
            return Err(AppError::UnsupportedHostArchitecture {
                architecture: host_arch.to_string(),
            });
        }
        validate_bundle_tree(&self.root)?;
        let executable = self.executable_path()?;
        verify_digests(
            &self.root,
            &executable,
            self.manifest.content_digest.as_ref(),
        )?;
        if self.manifest.signature.is_some() {
            return Err(AppError::InvalidSignature);
        }
        Ok(VerifiedBundle {
            root: self.root.clone(),
            manifest: self.manifest.clone(),
            executable,
        })
    }
}

// Unix paths are byte strings. A lossy UTF-8 conversion can merge distinct
// filenames. Preserve the same byte ordering for existing UTF-8 Bundles.
fn digest_path_bytes(path: &Path) -> &[u8] {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes()
    }
    #[cfg(not(unix))]
    path.as_os_str().as_encoded_bytes()
}

fn validate_bundle_tree(root: &Path) -> Result<(), AppError> {
    visit_regular_files(root, &mut |_| {})
}

fn visit_regular_files(root: &Path, visit: &mut impl FnMut(PathBuf)) -> Result<(), AppError> {
    let metadata = fs::symlink_metadata(root).map_err(|source| AppError::io(root, source))?;
    if !metadata.is_dir() {
        return Err(AppError::NotDirectory(root.to_owned()));
    }
    for entry in fs::read_dir(root).map_err(|source| AppError::io(root, source))? {
        let entry = entry.map_err(|source| AppError::io(root, source))?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|source| AppError::io(&path, source))?;
        if metadata.is_dir() {
            visit_regular_files(&path, visit)?;
        } else if metadata.is_file() {
            visit(path);
        } else if metadata.file_type().is_symlink() {
            return Err(AppError::UnsafePath {
                field: "Bundle".into(),
                path: path.to_string_lossy().into_owned(),
            });
        } else {
            return Err(AppError::InvalidField {
                field: "Bundle".into(),
                reason: "Bundle contains a special file".into(),
            });
        }
    }
    Ok(())
}

pub(crate) fn normalize_architecture(arch: &str) -> &str {
    match arch {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

pub(crate) fn architecture_matches(architectures: &[String], host_arch: &str) -> bool {
    let host = normalize_architecture(host_arch);
    architectures
        .iter()
        .any(|arch| normalize_architecture(arch) == host)
}

fn verify_digests(
    root: &Path,
    executable: &Path,
    content_digest: Option<&ContentDigest>,
) -> Result<(), AppError> {
    let Some(content_digest) = content_digest else {
        return Ok(());
    };
    for (relative, expected) in &content_digest.files {
        let path = if relative == "__executable__" {
            executable.to_path_buf()
        } else {
            let relative = RelativePath::parse("RongOSContentDigest", relative)?;
            ensure_inside(root, &relative)
        };
        if !path.is_file() {
            return Err(AppError::MissingDeclaredFile {
                path: if relative == "__executable__" {
                    executable
                        .strip_prefix(root)
                        .unwrap_or(executable)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    relative.clone()
                },
            });
        }
        let resolved = fs::canonicalize(&path).map_err(|source| AppError::io(&path, source))?;
        if !resolved.starts_with(root) {
            return Err(AppError::UnsafePath {
                field: "RongOSContentDigest".to_string(),
                path: relative.clone(),
            });
        }
        let actual = digest_file(&resolved)?;
        if actual != *expected {
            return Err(AppError::DigestMismatch {
                path: if relative == "__executable__" {
                    executable
                        .strip_prefix(root)
                        .unwrap_or(executable)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    relative.clone()
                },
                expected: expected.clone(),
                actual,
            });
        }
    }
    Ok(())
}

fn digest_file(path: &Path) -> Result<String, AppError> {
    let bytes = fs::read(path).map_err(|source| AppError::io(path, source))?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn different_raw_filenames_never_share_a_digest_key() {
        let first = std::ffi::OsStr::from_bytes(b"Contents/name-\xff");
        let second = std::ffi::OsStr::from_bytes(b"Contents/name-\xfe");
        assert_eq!(first.to_string_lossy(), second.to_string_lossy());
        assert_ne!(
            digest_path_bytes(Path::new(first)),
            digest_path_bytes(Path::new(second))
        );
        assert_eq!(digest_path_bytes(Path::new(first)), first.as_bytes());
    }
}
