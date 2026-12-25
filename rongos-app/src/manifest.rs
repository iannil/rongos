use crate::capability::{CapabilityAuthorization, CapabilityGrant, CapabilityName};
use crate::error::AppError;
use crate::paths::RelativePath;
use plist::{Dictionary, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Clone, Debug, PartialEq)]
pub struct AppManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub package_type: String,
    pub architectures: Vec<String>,
    pub main_executable: String,
    pub capabilities: Vec<CapabilityGrant>,
    pub dependencies: Vec<String>,
    pub conflicts: Vec<String>,
    pub services: Vec<AppService>,
    pub tools: Vec<String>,
    pub agents: Vec<String>,
    pub skills: Vec<String>,
    pub rules: Vec<String>,
    pub factory_lines: Vec<String>,
    pub web_resources: Vec<String>,
    pub config_schema: Option<String>,
    pub health_check: Option<String>,
    pub default_quota: Option<Quota>,
    pub content_digest: Option<ContentDigest>,
    pub signature: Option<AppSignature>,
}

/// Bundle 签名声明（09.2）。只承载数据；信任根与策略来自调用方给定的受控策略
/// （数据面），本 crate 不内置任何信任根。签名覆盖 `Bundle::payload_digest()`
/// 的载荷摘要串（不含内嵌本声明的 `Contents/Info.plist`，避免自指）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppSignature {
    pub algorithm: String,
    pub signer: String,
    /// 签名串（hex）
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AppService {
    pub name: String,
    pub properties: plist::Dictionary,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Quota {
    pub cpu_ms: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub pids: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentDigest {
    pub files: BTreeMap<String, String>,
}

impl AppManifest {
    pub fn from_plist(path: &Path) -> Result<Self, AppError> {
        let value = Value::from_file(path).map_err(|source| AppError::Plist {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_value(&value)
    }

    pub fn from_value(value: &Value) -> Result<Self, AppError> {
        let dictionary = value
            .as_dictionary()
            .ok_or_else(|| AppError::InvalidFieldType {
                field: "root".to_string(),
                expected: "dictionary",
            })?;

        let id = required_string(dictionary, "CFBundleIdentifier")?;
        let name = required_string(dictionary, "CFBundleName")?;
        let version = dictionary
            .get("CFBundleVersion")
            .and_then(Value::as_string)
            .ok_or_else(|| AppError::MissingField {
                field: "CFBundleVersion".to_string(),
            })?
            .to_string();
        validate_version(&version)?;
        let package_type = required_string(dictionary, "CFBundlePackageType")?;
        if package_type != "APPL" && package_type != "RAPP" {
            return Err(AppError::UnsupportedPackageType {
                actual: package_type,
            });
        }
        let main_executable = dictionary
            .get("RongOSMainExecutable")
            .and_then(Value::as_string)
            .ok_or_else(|| AppError::MissingField {
                field: "RongOSMainExecutable".to_string(),
            })?
            .to_string();
        RelativePath::parse("CFBundleExecutable", &main_executable)?;
        let architectures = parse_architectures(dictionary)?;
        let capabilities = parse_capabilities(dictionary)?;
        let services = parse_services(dictionary)?;

        Ok(Self {
            id,
            name,
            version,
            package_type,
            architectures,
            main_executable,
            capabilities,
            dependencies: optional_strings(dictionary, "RongOSDependencies")?,
            conflicts: optional_strings(dictionary, "RongOSConflicts")?,
            services,
            tools: optional_strings(dictionary, "RongOSTools")?,
            agents: optional_strings(dictionary, "RongOSAgents")?,
            skills: optional_strings(dictionary, "RongOSSkills")?,
            rules: optional_strings(dictionary, "RongOSRules")?,
            factory_lines: optional_strings(dictionary, "RongOSFactoryLines")?,
            web_resources: parse_web_resources(dictionary)?,
            config_schema: optional_string(dictionary, "RongOSConfigSchema")?,
            health_check: parse_health_check(dictionary.get("RongOSHealthCheck"))?,
            default_quota: parse_quota(dictionary.get("RongOSDefaultQuota"))?,
            content_digest: parse_content_digest(dictionary.get("RongOSContentDigest"))?,
            signature: parse_signature(dictionary.get("RongOSSignature"))?,
        })
    }
}

pub(crate) fn validate_version(version: &str) -> Result<(), AppError> {
    if version.is_empty()
        || version.len() > 96
        || version == "."
        || version == ".."
        || !version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '+')
        })
    {
        return Err(AppError::InvalidField {
            field: "CFBundleVersion".to_string(),
            reason: "version must be a safe single path component".to_string(),
        });
    }
    Ok(())
}

fn required_string(dictionary: &Dictionary, field: &str) -> Result<String, AppError> {
    dictionary
        .get(field)
        .and_then(Value::as_string)
        .map(ToOwned::to_owned)
        .ok_or_else(|| match dictionary.get(field) {
            Some(_) => AppError::InvalidFieldType {
                field: field.to_string(),
                expected: "string",
            },
            None => AppError::MissingField {
                field: field.to_string(),
            },
        })
}

fn optional_string(dictionary: &Dictionary, field: &str) -> Result<Option<String>, AppError> {
    match dictionary.get(field) {
        None => Ok(None),
        Some(value) => value
            .as_string()
            .map(ToOwned::to_owned)
            .map(Some)
            .ok_or_else(|| AppError::InvalidFieldType {
                field: field.to_string(),
                expected: "string",
            }),
    }
}

fn optional_strings(dictionary: &Dictionary, field: &str) -> Result<Vec<String>, AppError> {
    let Some(value) = dictionary.get(field) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| AppError::InvalidFieldType {
            field: field.to_string(),
            expected: "array",
        })?
        .iter()
        .map(|value| {
            value
                .as_string()
                .map(ToOwned::to_owned)
                .ok_or_else(|| AppError::InvalidFieldType {
                    field: field.to_string(),
                    expected: "array of strings",
                })
        })
        .collect()
}

fn parse_web_resources(dictionary: &Dictionary) -> Result<Vec<String>, AppError> {
    let resources = optional_strings(dictionary, "RongOSWebResources")?;
    for resource in &resources {
        let relative = RelativePath::parse("RongOSWebResources", resource)?;
        if relative.as_path() == Path::new(".") {
            return Err(AppError::UnsafePath {
                field: "RongOSWebResources".to_string(),
                path: resource.clone(),
            });
        }
    }
    Ok(resources)
}

fn parse_architectures(dictionary: &Dictionary) -> Result<Vec<String>, AppError> {
    let architectures = optional_strings(dictionary, "RongOSArchitectures")?;
    if architectures.is_empty() {
        return Err(AppError::MissingField {
            field: "RongOSArchitectures".to_string(),
        });
    }
    architectures
        .into_iter()
        .map(
            |architecture| match crate::bundle::normalize_architecture(&architecture) {
                canonical @ ("x86_64" | "aarch64" | "loongarch64" | "riscv64") => {
                    Ok(canonical.to_owned())
                }
                _ => Err(AppError::UnsupportedArchitecture { architecture }),
            },
        )
        .collect()
}

fn parse_capabilities(dictionary: &Dictionary) -> Result<Vec<CapabilityGrant>, AppError> {
    let value = dictionary
        .get("RongOSCapabilities")
        .ok_or_else(|| AppError::MissingField {
            field: "RongOSCapabilities".to_string(),
        })?;
    let values = value.as_array().ok_or_else(|| AppError::InvalidFieldType {
        field: "RongOSCapabilities".to_string(),
        expected: "array",
    })?;
    let mut grants = Vec::with_capacity(values.len());
    let mut names = BTreeSet::new();
    for value in values {
        let (name, authorization) = match value {
            Value::String(name) => {
                return Err(AppError::InvalidField {
                    field: "RongOSCapabilities".to_string(),
                    reason: format!("capability {name} requires an explicit authorization object"),
                });
            }
            Value::Dictionary(properties) => {
                let name = required_string(properties, "name")?;
                let authorization = required_string(properties, "authorization")?;
                (name, CapabilityAuthorization::parse(&authorization)?)
            }
            _ => {
                return Err(AppError::InvalidFieldType {
                    field: "RongOSCapabilities".to_string(),
                    expected: "array of strings or dictionaries",
                })
            }
        };
        let name = CapabilityName::parse(&name)?;
        if !names.insert(name.clone()) {
            return Err(AppError::Duplicate {
                kind: "capability",
                name: name.to_string(),
            });
        }
        grants.push(CapabilityGrant::new(name, authorization));
    }
    Ok(grants)
}

fn parse_services(dictionary: &Dictionary) -> Result<Vec<AppService>, AppError> {
    let Some(value) = dictionary.get("RongOSServices") else {
        return Ok(Vec::new());
    };
    let values = value.as_array().ok_or_else(|| AppError::InvalidFieldType {
        field: "RongOSServices".to_string(),
        expected: "array",
    })?;
    let mut services = Vec::with_capacity(values.len());
    let mut names = BTreeSet::new();
    for value in values {
        let properties = value
            .as_dictionary()
            .ok_or_else(|| AppError::InvalidFieldType {
                field: "RongOSServices".to_string(),
                expected: "array of dictionaries",
            })?;
        let name = properties
            .get("Name")
            .or_else(|| properties.get("name"))
            .and_then(Value::as_string)
            .ok_or_else(|| AppError::MissingField {
                field: "RongOSServices.Name".to_string(),
            })?
            .to_string();
        validate_service_name(&name)?;
        if !names.insert(name.clone()) {
            return Err(AppError::Duplicate {
                kind: "service",
                name,
            });
        }
        if let Some(field) = forbidden_hook(properties) {
            return Err(AppError::ForbiddenInstallHook {
                service: name,
                field,
            });
        }
        services.push(AppService {
            name,
            properties: properties.clone(),
        });
    }
    Ok(services)
}

fn validate_service_name(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.starts_with(['.', '-'])
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(AppError::UnsafePath {
            field: "RongOSServices.Name".to_string(),
            path: name.to_string(),
        });
    }
    Ok(())
}

fn forbidden_hook(value: &Dictionary) -> Option<String> {
    value.iter().find_map(|(key, nested)| {
        let normalized = key.to_ascii_lowercase();
        if matches!(
            normalized.as_str(),
            "preinstall" | "postinstall" | "install_hook" | "shell" | "shell_hook"
        ) {
            return Some(key.clone());
        }
        forbidden_hook_value(nested)
    })
}

fn forbidden_hook_value(value: &Value) -> Option<String> {
    match value {
        Value::Dictionary(dictionary) => forbidden_hook(dictionary),
        Value::Array(values) => values.iter().find_map(forbidden_hook_value),
        _ => None,
    }
}

fn parse_signature(value: Option<&Value>) -> Result<Option<AppSignature>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    // 签名声明必须是结构化字典（algorithm/signer/signature），裸字符串等形态一律拒绝；
    // 字典本身只做结构解析，真伪由 Bundle 验签路径对照受控策略判定。
    let dictionary = value.as_dictionary().ok_or(AppError::InvalidSignature)?;
    let field = |name: &str| -> Result<String, AppError> {
        dictionary
            .get(name)
            .and_then(Value::as_string)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(ToOwned::to_owned)
            .ok_or(AppError::InvalidSignature)
    };
    Ok(Some(AppSignature {
        algorithm: field("algorithm")?,
        signer: field("signer")?,
        signature: field("signature")?,
    }))
}

fn parse_health_check(value: Option<&Value>) -> Result<Option<String>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let check = value
        .as_string()
        .ok_or_else(|| AppError::InvalidFieldType {
            field: "RongOSHealthCheck".to_string(),
            expected: "string",
        })?;
    if !matches!(check.trim(), "bundle_integrity" | "service_declared") {
        return Err(AppError::UnsupportedHealthCheck {
            check: check.to_string(),
        });
    }
    Ok(Some(check.to_string()))
}

fn parse_quota(value: Option<&Value>) -> Result<Option<Quota>, AppError> {
    let Some(Value::Dictionary(dictionary)) = value else {
        return match value {
            None => Ok(None),
            Some(_) => Err(AppError::InvalidFieldType {
                field: "RongOSDefaultQuota".to_string(),
                expected: "dictionary",
            }),
        };
    };
    Ok(Some(Quota {
        cpu_ms: optional_integer(dictionary, "cpu_ms")?,
        memory_bytes: optional_integer(dictionary, "memory_bytes")?,
        pids: optional_integer(dictionary, "pids")?,
    }))
}

fn optional_integer(dictionary: &Dictionary, field: &str) -> Result<Option<u64>, AppError> {
    match dictionary.get(field) {
        None => Ok(None),
        Some(Value::Integer(value)) => {
            value
                .as_unsigned()
                .map(Some)
                .ok_or_else(|| AppError::InvalidField {
                    field: field.to_string(),
                    reason: "expected a non-negative integer".to_string(),
                })
        }
        Some(_) => Err(AppError::InvalidFieldType {
            field: field.to_string(),
            expected: "integer",
        }),
    }
}

fn parse_content_digest(value: Option<&Value>) -> Result<Option<ContentDigest>, AppError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let mut files = BTreeMap::new();
    match value {
        Value::String(digest) => {
            files.insert(
                "__executable__".to_string(),
                validate_digest("__executable__", digest)?,
            );
        }
        Value::Dictionary(dictionary) => {
            for (path, value) in dictionary {
                let relative = RelativePath::parse("RongOSContentDigest", path)?;
                let digest = value
                    .as_string()
                    .ok_or_else(|| AppError::InvalidFieldType {
                        field: format!("RongOSContentDigest.{path}"),
                        expected: "string",
                    })?;
                files.insert(
                    relative.as_path().to_string_lossy().into_owned(),
                    validate_digest(path, digest)?,
                );
            }
        }
        _ => {
            return Err(AppError::InvalidFieldType {
                field: "RongOSContentDigest".to_string(),
                expected: "string or dictionary",
            })
        }
    }
    Ok(Some(ContentDigest { files }))
}

fn validate_digest(path: &str, digest: &str) -> Result<String, AppError> {
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(AppError::InvalidDigest {
            path: path.to_string(),
            digest: digest.to_string(),
        });
    }
    Ok(digest.to_ascii_lowercase())
}
