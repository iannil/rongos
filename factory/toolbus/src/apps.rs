use crate::{ToolPlugin, ToolTransport, ToolRegistry, ToolRoot};
use rongos_app::manifest::{AppManifest, AppService};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug)]
pub struct EnabledApp {
    pub id: String,
    pub version: String,
    pub architecture: String,
    pub digest: String,
    pub bundle_path: PathBuf,
    pub manifest: AppManifest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPluginMetadata {
    pub app_id: String,
    pub app_version: String,
    pub plugin_id: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    #[error("App {app_id} 的工具声明 {path} 无效: {message}")]
    InvalidAppPlugin {
        app_id: String,
        path: PathBuf,
        message: String,
    },
    #[error("工具目录加载失败: {0}")]
    Registry(String),
}

pub fn plugins_for_app(app: &EnabledApp) -> Result<Vec<ToolPlugin>, ToolError> {
    let mut plugins = Vec::new();
    for declared in &app.manifest.tools {
        let path = resolve_declaration(&app.bundle_path, declared, ["Contents/Tools", "Contents/MCP"])
            .ok_or_else(|| ToolError::InvalidAppPlugin {
                app_id: app.id.clone(),
                path: PathBuf::from(declared),
                message: "工具声明路径不在 Bundle 内或文件不存在".into(),
            })?;
        plugins.push(load_plugin(app, &path)?);
    }
    for service in &app.manifest.services {
        let Some(declared) = service_plugin_path(service) else {
            continue;
        };
        let path = resolve_declaration(&app.bundle_path, &declared, ["Contents/MCP", "Contents/Tools"])
            .ok_or_else(|| ToolError::InvalidAppPlugin {
                app_id: app.id.clone(),
                path: PathBuf::from(&declared),
                message: format!("服务 {} 的插件文件不存在或越界", service.name),
            })?;
        plugins.push(load_plugin(app, &path)?);
    }
    Ok(plugins)
}

fn service_plugin_path(service: &AppService) -> Option<String> {
    ["ToolPlugin", "Plugin", "MCP", "Manifest"]
        .iter()
        .find_map(|key| service.properties.get(*key).and_then(|value| value.as_string()).map(str::to_owned))
}

fn load_plugin(app: &EnabledApp, path: &Path) -> Result<ToolPlugin, ToolError> {
    let text = std::fs::read_to_string(path).map_err(|error| ToolError::InvalidAppPlugin {
        app_id: app.id.clone(),
        path: path.to_path_buf(),
        message: format!("读取失败: {error}"),
    })?;
    let mut plugin = ToolPlugin::from_toml_str(&text).map_err(|message| ToolError::InvalidAppPlugin {
        app_id: app.id.clone(),
        path: path.to_path_buf(),
        message,
    })?;
    resolve_transport_paths(&mut plugin, &app.bundle_path).map_err(|message| ToolError::InvalidAppPlugin {
        app_id: app.id.clone(),
        path: path.to_path_buf(),
        message,
    })?;
    plugin.validate().map_err(|message| ToolError::InvalidAppPlugin {
        app_id: app.id.clone(),
        path: path.to_path_buf(),
        message,
    })?;
    Ok(plugin)
}

fn resolve_transport_paths(plugin: &mut ToolPlugin, bundle: &Path) -> Result<(), String> {
    match &mut plugin.transport {
        ToolTransport::McpStdio { command, root, .. } => {
            if !Path::new(command).is_absolute() {
                *command = resolve_bundle_path(bundle, command)?
                    .to_str()
                    .ok_or_else(|| "工具 command 路径不是合法 UTF-8".to_string())?
                    .to_owned();
            }
            if let ToolRoot::Fixed(path) = root {
                if !Path::new(path).is_absolute() {
                    *path = resolve_bundle_path(bundle, path)?
                        .to_str()
                        .ok_or_else(|| "工具 root 路径不是合法 UTF-8".to_string())?
                        .to_owned();
                }
            }
        }
        ToolTransport::RongosBundle { bundle_path, .. } => {
            if !Path::new(bundle_path).is_absolute() {
                *bundle_path = resolve_bundle_path(bundle, bundle_path)?
                    .to_str()
                    .ok_or_else(|| "工具 Bundle 路径不是合法 UTF-8".to_string())?
                    .to_owned();
            }
        }
        ToolTransport::McpHttp { .. } => {}
    }
    Ok(())
}

fn resolve_declaration(bundle: &Path, declared: &str, prefixes: [&str; 2]) -> Option<PathBuf> {
    let path = Path::new(declared);
    if path.is_absolute() || path.components().any(|component| component == Component::ParentDir) {
        return None;
    }
    let mut candidates = Vec::new();
    if declared.starts_with("Contents/") {
        candidates.push(bundle.join(path));
    } else {
        for prefix in prefixes {
            candidates.push(bundle.join(prefix).join(path));
        }
    }
    candidates.into_iter().find(|path| path.is_file() && path.starts_with(bundle))
}

fn resolve_bundle_path(bundle: &Path, declared: &str) -> Result<PathBuf, String> {
    let path = Path::new(declared);
    if path.is_absolute() || path.components().any(|component| component == Component::ParentDir) {
        return Err(format!("Bundle 内路径非法: {declared}"));
    }
    let candidate = if declared.starts_with("Contents/") {
        bundle.join(path)
    } else {
        bundle.join("Contents").join(path)
    };
    if !candidate.starts_with(bundle) || !(candidate.is_file() || candidate.is_dir()) {
        return Err(format!("Bundle 文件不存在: {}", candidate.display()));
    }
    Ok(candidate)
}

impl ToolRegistry {
    pub fn load_enabled_apps(&mut self, apps: &[EnabledApp]) -> Result<(), ToolError> {
        let mut next = self.clone();
        for slot in &next.app_slots {
            next.active_by_slot.remove(slot);
            next.app_metadata.remove(slot);
        }
        next.app_slots.clear();
        for app in apps {
            for plugin in plugins_for_app(app)? {
                let slot = plugin.slot.clone();
                next.register(plugin).map_err(|message| ToolError::InvalidAppPlugin {
                    app_id: app.id.clone(),
                    path: app.bundle_path.clone(),
                    message,
                })?;
                next.app_slots.insert(slot.clone());
                next.app_metadata.insert(
                    slot.clone(),
                    AppPluginMetadata {
                        app_id: app.id.clone(),
                        app_version: app.version.clone(),
                        plugin_id: next.active_by_slot.get(&slot).unwrap().id.clone(),
                    },
                );
            }
        }
        *self = next;
        Ok(())
    }
}
