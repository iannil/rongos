use crate::error::AppError;
use crate::manifest::{AppManifest, ContentDigest};
use crate::paths::{ensure_inside, RelativePath};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// 受控签名策略在 bundle 验签面的投影（09.2）。本 crate 不内置任何信任根或策略；
/// 调用方须从**受控**策略记录（标准管理员/主管方确认）构造该投影。`controlled`
/// 默认假：未受控策略不生效，带签名的 bundle 不能被接受。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BundleSignaturePolicy {
    pub policy_id: String,
    pub version: String,
    /// 策略算法（实现支持 `ed25519`）
    pub algorithm: String,
    /// 信任根集合：root_id -> 公钥材料（hex）
    pub trust_roots: BTreeMap<String, String>,
    /// 必需签名者/角色
    pub required_signers: BTreeSet<String>,
    /// 仅当策略记录处于受控态时为真（默认假：未受控即无效）
    pub controlled: bool,
}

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
        self.digest_files(files)
    }

    /// 载荷摘要（09.2）：与 `content_digest` 同算法，但不含 `Contents/Info.plist`
    /// ——签名声明内嵌在 Info.plist 里，签名不能覆盖包含自身的摘要。签名覆盖
    /// 该摘要串（UTF-8 字节）。
    pub fn payload_digest(&self) -> Result<String, AppError> {
        let mut files = Vec::new();
        visit_regular_files(&self.root, &mut |file| files.push(file))?;
        files.retain(|file| {
            file.strip_prefix(&self.root)
                .map(|relative| relative != Path::new("Contents/Info.plist"))
                .unwrap_or(true)
        });
        self.digest_files(files)
    }

    fn digest_files(&self, mut files: Vec<PathBuf>) -> Result<String, AppError> {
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
        self.verify_with_signature_policy(host_arch, None)
    }

    /// 策略化验签（09.2）。未经验证的签名保持拒绝：
    /// - 无策略（`None`）：无签名接受，带签名拒绝；
    /// - 有策略但未受控：一律拒绝（策略不生效，fail-closed）；
    /// - 受控策略：带签名须算法受支持且与策略一致、签发者为策略必需、由策略信任根
    ///   之一对 `payload_digest()` 验签通过才接受；无签名拒绝（策略要求签名）。
    pub fn verify_with_signature_policy(
        &self,
        host_arch: &str,
        policy: Option<&BundleSignaturePolicy>,
    ) -> Result<VerifiedBundle, AppError> {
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
        self.verify_signature(policy)?;
        Ok(VerifiedBundle {
            root: self.root.clone(),
            manifest: self.manifest.clone(),
            executable,
        })
    }

    fn verify_signature(&self, policy: Option<&BundleSignaturePolicy>) -> Result<(), AppError> {
        let Some(signature) = self.manifest.signature.as_ref() else {
            return match policy {
                // 无策略：无签名是既有形态，接受；受控策略要求签名：无签名拒绝。
                None => Ok(()),
                Some(_) => Err(AppError::InvalidSignature),
            };
        };
        let Some(policy) = policy else {
            // 未经验证的签名保持拒绝：没有受控策略就不能接受带签名 bundle。
            return Err(AppError::InvalidSignature);
        };
        if !policy.controlled {
            return Err(AppError::InvalidSignature);
        }
        if !signature.algorithm.eq_ignore_ascii_case(SUPPORTED_SIGNATURE_ALGORITHM)
            || !policy.algorithm.eq_ignore_ascii_case(&signature.algorithm)
        {
            // 未知算法或与策略算法不一致。
            return Err(AppError::InvalidSignature);
        }
        if !policy.required_signers.contains(&signature.signer) {
            return Err(AppError::InvalidSignature);
        }
        let payload = self.payload_digest()?;
        for public_key in policy.trust_roots.values() {
            if verify_ed25519(public_key, payload.as_bytes(), &signature.signature).is_ok() {
                return Ok(());
            }
        }
        // 坏签名，或签名密钥不在策略信任根集合内（信任根未受控）。
        Err(AppError::InvalidSignature)
    }
}

/// 实现支持的签名算法（固定枚举，09.2 仅 Ed25519）。
const SUPPORTED_SIGNATURE_ALGORITHM: &str = "ed25519";

fn verify_ed25519(public_key: &str, message: &[u8], signature_hex: &str) -> Result<(), ()> {
    let key = decode_hex(public_key).ok_or(())?;
    let signature = decode_hex(signature_hex).ok_or(())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(message, &signature)
        .map_err(|_| ())
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        bytes.push((high << 4) | low);
    }
    Some(bytes)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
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
