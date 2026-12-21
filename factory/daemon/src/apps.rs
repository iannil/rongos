pub use factory_toolbus::apps::EnabledApp;
use factory_toolbus::ToolPlugin;
use rongos_app::{AppError, AppRegistry, Bundle};
use std::path::Path;

pub struct AppDiscovery;

impl AppDiscovery {
    pub fn load_registry(path: &Path) -> Result<Vec<EnabledApp>, AppError> {
        let registry = AppRegistry::load(path)?;
        let host_arch = std::env::consts::ARCH;
        let mut apps = Vec::new();
        for record in registry.apps.values().filter(|record| record.enabled) {
            if normalize_architecture(&record.architecture) != host_arch {
                return Err(invalid_record(
                    record.app_id.as_str(),
                    "architecture",
                    "registry architecture does not match the host",
                ));
            }
            let bundle = Bundle::open(&record.bundle_path)?;
            let verified = bundle.verify(host_arch)?;
            let digest = bundle.content_digest()?;
            if verified.manifest.id != record.app_id {
                return Err(invalid_record(record.app_id.as_str(), "app_id", "Bundle manifest ID does not match registry"));
            }
            if verified.manifest.version != record.version {
                return Err(invalid_record(record.app_id.as_str(), "version", "Bundle manifest version does not match registry"));
            }
            if digest != record.digest {
                return Err(invalid_record(record.app_id.as_str(), "digest", "Bundle content digest does not match registry"));
            }
            if record.signature_status != "unsigned" {
                return Err(invalid_record(
                    record.app_id.as_str(),
                    "signature_status",
                    "Bundle signature status is not supported by this verifier",
                ));
            }
            apps.push(EnabledApp {
                id: record.app_id.clone(),
                version: record.version.clone(),
                architecture: record.architecture.clone(),
                digest,
                bundle_path: verified.root,
                manifest: verified.manifest,
            });
        }
        Ok(apps)
    }

    pub fn plugins_for_app(app: &EnabledApp) -> Result<Vec<ToolPlugin>, AppError> {
        factory_toolbus::apps::plugins_for_app(app).map_err(|error| AppError::InvalidField {
            field: format!("App {} tools", app.id),
            reason: error.to_string(),
        })
    }
}

fn normalize_architecture(architecture: &str) -> &str {
    match architecture {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        other => other,
    }
}

fn invalid_record(app_id: &str, field: &str, reason: &str) -> AppError {
    AppError::InvalidField {
        field: format!("registry.apps.{app_id}.{field}"),
        reason: reason.to_string(),
    }
}
