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
                return Err(invalid_record(
                    record.app_id.as_str(),
                    "app_id",
                    "Bundle manifest ID does not match registry",
                ));
            }
            if verified.manifest.version != record.version {
                return Err(invalid_record(
                    record.app_id.as_str(),
                    "version",
                    "Bundle manifest version does not match registry",
                ));
            }
            if digest != record.digest {
                return Err(invalid_record(
                    record.app_id.as_str(),
                    "digest",
                    "Bundle content digest does not match registry",
                ));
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

/// Validated declarations. Reload never executes an Agent or evaluates a rule.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct AppResource {
    pub app_id: String,
    pub version: String,
    pub kind: String,
    pub id: String,
    pub path: String,
    pub slots: Vec<String>,
}

#[derive(serde::Deserialize)]
struct AgentEntry {
    name: String,
    entry: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinePack {
    id: String,
    slots: Vec<String>,
}

pub fn load_resources(
    apps: &[EnabledApp],
    tools: &factory_toolbus::ToolRegistry,
) -> Result<Vec<AppResource>, AppError> {
    use rongos_app::paths::RelativePath;
    use std::collections::BTreeSet;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let mut resources = Vec::new();
    let mut ids = BTreeSet::new();
    for app in apps {
        let manifest = &app.manifest;
        for (kind, dir, paths) in [
            ("agent", "Contents/Agents", &manifest.agents),
            ("skill", "Contents/Skills", &manifest.skills),
            ("rule", "Contents/Rules", &manifest.rules),
            ("line", "Contents/PlugIns", &manifest.factory_lines),
        ] {
            for path in paths {
                let invalid =
                    || invalid_record(&app.id, kind, "invalid or duplicate Bundle resource");
                let relative = RelativePath::parse(kind, path)?;
                let file = app.bundle_path.join(relative.as_path());
                if !relative.as_path().starts_with(dir) || relative.as_path() == Path::new(dir) {
                    return Err(invalid());
                }
                let mut slots = Vec::new();
                let id = match kind {
                    "agent" => {
                        let text = fs::read_to_string(file.join("manifest.toml"))
                            .map_err(|_| invalid())?;
                        let entry: AgentEntry = toml::from_str(&text).map_err(|_| invalid())?;
                        let exe = file.join(RelativePath::parse(kind, &entry.entry)?.as_path());
                        let meta = fs::symlink_metadata(exe).map_err(|_| invalid())?;
                        if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
                            return Err(invalid());
                        }
                        entry.name
                    }
                    "line" => {
                        let text = fs::read_to_string(&file).map_err(|_| invalid())?;
                        let pack: LinePack = toml::from_str(&text).map_err(|_| invalid())?;
                        if pack.slots.is_empty()
                            || pack.slots.iter().any(|slot| {
                                !tools.app_metadata_for_slot(slot).is_some_and(|meta| {
                                    meta.app_id == app.id && meta.app_version == app.version
                                })
                            })
                        {
                            return Err(invalid());
                        }
                        slots = pack.slots;
                        pack.id
                    }
                    _ => {
                        if !file.is_file()
                            || fs::read_to_string(&file)
                                .map_err(|_| invalid())?
                                .trim()
                                .is_empty()
                        {
                            return Err(invalid());
                        }
                        file.file_stem()
                            .and_then(|s| s.to_str())
                            .ok_or_else(invalid)?
                            .to_owned()
                    }
                };
                if !factory_core::ids::is_safe_id(&id, 96)
                    || !ids.insert((&app.id, kind, id.clone()))
                {
                    return Err(invalid());
                }
                resources.push(AppResource {
                    app_id: app.id.clone(),
                    version: app.version.clone(),
                    kind: kind.into(),
                    id,
                    path: path.clone(),
                    slots,
                });
            }
        }
    }
    Ok(resources)
}
