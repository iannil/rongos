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

/// 已解析并校验通过的 web 资源：bundle 内相对路径、文件内容与 `sha256:<hex>` 摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebResource {
    pub path: String,
    pub bytes: Vec<u8>,
    pub digest: String,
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
        resolve_web_resources(&root, &manifest.web_resources)?;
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

    /// 签名载荷摘要（09.2）：覆盖「除签名字节外的整份清单 + 其余全部文件」。
    ///
    /// - 清单段：解析 `Contents/Info.plist` 字典、递归按键名升序重建（规范序，与文件里
    ///   的键顺序无关）后序列化，并把签名条目里的**签名字节**置空——自指只约束签名值
    ///   本身；签发者/算法声明与其余全部清单字段（能力授予、主可执行文件、服务、配额、
    ///   内容摘要等）都在载荷保护范围内。
    /// - 文件段：其余每个文件按相对路径字节排序，路径与内容各带 8 字节小端长度前缀
    ///   （无歧义帧）。既有 `content_digest()` 的 `路径 + 0x00 + 内容 + 0x00` 编码没有
    ///   长度前缀（合并/删除文件可产生相同哈希输入），不得作为签名载荷。
    ///
    /// 前缀 `sha256v2:` 与既有 `content_digest()` 区分；签名覆盖该摘要串（UTF-8 字节）。
    pub fn payload_digest(&self) -> Result<String, AppError> {
        let mut hasher = Sha256::new();
        let manifest = canonical_manifest_bytes(&self.root.join("Contents/Info.plist"))?;
        hasher.update(PAYLOAD_MANIFEST_LABEL);
        hasher.update((manifest.len() as u64).to_le_bytes());
        hasher.update(&manifest);
        let mut files = Vec::new();
        visit_regular_files(&self.root, &mut |file| files.push(file))?;
        files.retain(|file| {
            file.strip_prefix(&self.root)
                .map(|relative| relative != Path::new("Contents/Info.plist"))
                .unwrap_or(true)
        });
        files.sort_unstable_by(|a, b| digest_path_bytes(a).cmp(digest_path_bytes(b)));
        for file in files {
            let relative = file.strip_prefix(&self.root).expect("visited Bundle child");
            let path_bytes = digest_path_bytes(relative);
            let bytes = fs::read(&file).map_err(|source| AppError::io(&file, source))?;
            hasher.update((path_bytes.len() as u64).to_le_bytes());
            hasher.update(path_bytes);
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Ok(format!(
            "sha256v2:{}",
            hasher
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ))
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

    pub fn web_resources(&self) -> Result<Vec<WebResource>, AppError> {
        resolve_web_resources(&self.root, &self.manifest.web_resources)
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
        self.web_resources()?;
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

/// 载荷摘要里清单段的固定标签（与文件段的帧区分）。
const PAYLOAD_MANIFEST_LABEL: &[u8] = b"rongos.bundle-payload.v2/manifest\0";
/// 清单里的签名条目键。
const SIGNATURE_KEY: &str = "RongOSSignature";

/// 清单的规范序列化（签名载荷的清单段）：解析字典 → 签名条目里的签名字节置空 →
/// 递归按键名升序重建后序列化。plist 的 `Dictionary` 按插入序保存与写出，故重建为
/// 排序后的插入序即可得到与文件键顺序无关的规范字节。
fn canonical_manifest_bytes(path: &Path) -> Result<Vec<u8>, AppError> {
    let value = plist::Value::from_file(path)
        .map_err(|source| AppError::Plist { path: path.to_path_buf(), source })?;
    let mut dictionary = value.as_dictionary().cloned().ok_or_else(|| AppError::InvalidField {
        field: "Contents/Info.plist".to_string(),
        reason: "manifest must be a dictionary".to_string(),
    })?;
    if let Some(entry) = dictionary.get_mut(SIGNATURE_KEY) {
        match entry {
            // 只豁免签名字节本身；algorithm/signer 声明仍计入载荷。
            plist::Value::Dictionary(signature) => {
                signature.insert("signature".to_string(), plist::Value::String(String::new()));
            }
            other => *other = plist::Value::String(String::new()),
        }
    }
    let mut out = Vec::new();
    canonical_value(&plist::Value::Dictionary(dictionary))
        .to_writer_xml(&mut out)
        .map_err(|source| AppError::Plist { path: path.to_path_buf(), source })?;
    Ok(out)
}

/// 递归重建为按键名升序的字典/数组（其余标量原样保留）。
fn canonical_value(value: &plist::Value) -> plist::Value {
    match value {
        plist::Value::Array(items) => {
            plist::Value::Array(items.iter().map(canonical_value).collect())
        }
        plist::Value::Dictionary(dictionary) => {
            let mut keys: Vec<&String> = dictionary.keys().collect();
            keys.sort_unstable();
            let mut sorted = plist::Dictionary::new();
            for key in keys {
                if let Some(child) = dictionary.get(key) {
                    sorted.insert(key.clone(), canonical_value(child));
                }
            }
            plist::Value::Dictionary(sorted)
        }
        other => other.clone(),
    }
}

fn validate_bundle_tree(root: &Path) -> Result<(), AppError> {
    visit_regular_files(root, &mut |_| {})
}

/// 解析并校验 `RongOSWebResources`：每项必须是 bundle 内普通文件，拒绝符号链接与越界，
/// 读内容并计算 `sha256:<hex>` 摘要。任何违规都是硬错误（fail-closed），不静默忽略。
pub fn resolve_web_resources(root: &Path, declared: &[String]) -> Result<Vec<WebResource>, AppError> {
    let root = fs::canonicalize(root).map_err(|source| AppError::io(root, source))?;
    let mut resources = Vec::with_capacity(declared.len());
    for declared_path in declared {
        let relative = RelativePath::parse("RongOSWebResources", declared_path)?;
        let path = root.join(relative.as_path());
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(AppError::MissingDeclaredFile {
                    path: declared_path.clone(),
                })
            }
            Err(error) => return Err(AppError::io(&path, error)),
        };
        if metadata.file_type().is_symlink() {
            return Err(AppError::InvalidField {
                field: "RongOSWebResources".to_string(),
                reason: format!("{declared_path}: web resource must not be a symlink"),
            });
        }
        if !metadata.is_file() {
            return Err(AppError::InvalidField {
                field: "RongOSWebResources".to_string(),
                reason: format!("{declared_path}: web resource must be a regular file"),
            });
        }
        let resolved = fs::canonicalize(&path).map_err(|source| AppError::io(&path, source))?;
        if !resolved.starts_with(&root) {
            return Err(AppError::UnsafePath {
                field: "RongOSWebResources".to_string(),
                path: declared_path.clone(),
            });
        }
        let bytes = fs::read(&resolved).map_err(|source| AppError::io(&resolved, source))?;
        let digest = Sha256::digest(&bytes);
        let digest = format!(
            "sha256:{}",
            digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
        );
        resources.push(WebResource {
            path: declared_path.clone(),
            bytes,
            digest,
        });
    }
    Ok(resources)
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
