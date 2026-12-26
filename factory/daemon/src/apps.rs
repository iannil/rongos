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
    /// web、skill 和 rule 的文件内容摘要（`sha256:<hex>`）；其它资源种类为空串。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub digest: String,
}

/// 已启用 Portal Bundle 的受控页面快照：运行时从 web 资源文件读取的内容与摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalPage {
    pub html: String,
    pub app_id: String,
    pub version: String,
    /// 页面文件内容的 `sha256:<hex>` 摘要
    pub digest: String,
}

impl PortalPage {
    /// 重连一致版本头：`<app_id>@<version>:<digest 前 16 个 hex 字符>`。
    pub fn version_header(&self) -> String {
        let hex = self.digest.strip_prefix("sha256:").unwrap_or(&self.digest);
        let prefix: String = hex.chars().take(16).collect();
        format!("{}@{}:{}", self.app_id, self.version, prefix)
    }
}

/// 取已启用 App 的第一个 web 资源；多个 App 时按 app_id 升序取第一个，保持确定性。
pub fn portal_page(apps: &[EnabledApp]) -> Result<Option<PortalPage>, AppError> {
    let mut ordered: Vec<&EnabledApp> = apps.iter().collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));
    for app in ordered {
        if app.manifest.web_resources.is_empty() {
            continue;
        }
        let resources =
            rongos_app::bundle::resolve_web_resources(&app.bundle_path, &app.manifest.web_resources)?;
        let Some(resource) = resources.into_iter().next() else {
            continue;
        };
        let html = String::from_utf8(resource.bytes).map_err(|_| AppError::InvalidField {
            field: "RongOSWebResources".to_string(),
            reason: format!("{}: web resource is not valid UTF-8", resource.path),
        })?;
        return Ok(Some(PortalPage {
            html,
            app_id: app.id.clone(),
            version: app.version.clone(),
            digest: resource.digest,
        }));
    }
    Ok(None)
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
                let mut digest = String::new();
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
                        let text = fs::read_to_string(&file).map_err(|_| invalid())?;
                        if text.trim().is_empty() {
                            return Err(invalid());
                        }
                        digest = format!("sha256:{}", abi::sha256::sha256_hex(text.as_bytes()));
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
                    digest,
                });
            }
        }
        let web_resources =
            rongos_app::bundle::resolve_web_resources(&app.bundle_path, &manifest.web_resources)?;
        for (index, resource) in web_resources.iter().enumerate() {
            let id = Path::new(&resource.path)
                .file_stem()
                .and_then(|stem| stem.to_str())
                .filter(|stem| factory_core::ids::is_safe_id(stem, 96))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("web-{index}"));
            if !ids.insert((&app.id, "web", id.clone())) {
                return Err(invalid_record(
                    &app.id,
                    "web",
                    "invalid or duplicate Bundle resource",
                ));
            }
            resources.push(AppResource {
                app_id: app.id.clone(),
                version: app.version.clone(),
                kind: "web".into(),
                id,
                path: resource.path.clone(),
                slots: Vec::new(),
                digest: resource.digest.clone(),
            });
        }
    }
    Ok(resources)
}

#[cfg(test)]
mod tests {
    use super::PortalPage;

    #[test]
    fn portal_version_header_uses_app_version_and_first_16_digest_hex_chars() {
        let page = PortalPage {
            html: String::new(),
            app_id: "org.rongos.portal".into(),
            version: "1.0.0".into(),
            digest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .into(),
        };
        assert_eq!(
            page.version_header(),
            "org.rongos.portal@1.0.0:0123456789abcdef"
        );
    }
}
