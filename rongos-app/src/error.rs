use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("filesystem error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("property-list parse error at {path}: {source}")]
    Plist {
        path: PathBuf,
        #[source]
        source: plist::Error,
    },
    #[error("bundle path is not a directory: {0}")]
    NotDirectory(PathBuf),
    #[error("bundle directory must end in .app: {0}")]
    InvalidBundleExtension(PathBuf),
    #[error("missing required manifest field {field}")]
    MissingField { field: String },
    #[error("manifest field {field} must be a {expected}")]
    InvalidFieldType {
        field: String,
        expected: &'static str,
    },
    #[error("invalid manifest field {field}: {reason}")]
    InvalidField { field: String, reason: String },
    #[error("unsupported bundle package type {actual}")]
    UnsupportedPackageType { actual: String },
    #[error("unsafe relative path in {field}: {path}")]
    UnsafePath { field: String, path: String },
    #[error("duplicate {kind} name {name}")]
    Duplicate { kind: &'static str, name: String },
    #[error("unknown capability authorization level {level}")]
    UnknownCapabilityAuthorization { level: String },
    #[error("capability {capability} is not declared by the application")]
    CapabilityNotDeclared { capability: String },
    #[error("capability {capability} requires {level}")]
    CapabilityApprovalRequired { capability: String, level: String },
    #[error("unsupported architecture {architecture}")]
    UnsupportedArchitecture { architecture: String },
    #[error("host architecture {architecture} is not supported by this bundle")]
    UnsupportedHostArchitecture { architecture: String },
    #[error("bundle is missing executable {path}")]
    MissingExecutable { path: PathBuf },
    #[error("bundle is missing declared file {path}")]
    MissingDeclaredFile { path: String },
    #[error("service {service} contains forbidden install hook {field}")]
    ForbiddenInstallHook { service: String, field: String },
    #[error("content digest mismatch for {path}: expected {expected}, actual {actual}")]
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("invalid content digest for {path}: {digest}")]
    InvalidDigest { path: String, digest: String },
    #[error("registry parse error at {path}: {source}")]
    RegistryParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("application {app_id} is not registered")]
    UnknownApp { app_id: String },
    #[error("registry serialization error at {path}: {source}")]
    RegistrySerialize {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    // The rename has already published the new registry. Keep recovery data
    // until the parent directory has also been synced.
    #[error("cannot sync registry directory {path}: {source}")]
    RegistrySync {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("application {app_id} is not installed")]
    NotInstalled { app_id: String },
    #[error("application {app_id} must be enabled before launch")]
    NotEnabled { app_id: String },
    #[error("application {app_id} health check failed for version {version}")]
    HealthCheckFailed {
        app_id: String,
        version: String,
        diagnostics: PathBuf,
    },
    #[error("application {app_id} has no previous version to roll back to")]
    NoRollbackVersion { app_id: String },
    #[error("application {app_id} has no configured service supervisor")]
    SupervisorUnavailable { app_id: String },
    #[error("unsupported health check declaration {check}")]
    UnsupportedHealthCheck { check: String },
    #[error("invalid or unverifiable Bundle signature")]
    InvalidSignature,
    #[error("invalid lifecycle state for application {app_id}: {state}")]
    InvalidLifecycleState { app_id: String, state: String },
}

impl AppError {
    pub(crate) fn io(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}
