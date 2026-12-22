use crate::{ToolPlugin, ToolRegistry, ToolRoot, ToolTransport};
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
    let bundle = canonical_bundle_root(app)?;
    let mut plugins = Vec::new();
    for declared in &app.manifest.tools {
        let path = resolve_declaration(&bundle, declared, ["Contents/Tools", "Contents/MCP"])
            .ok_or_else(|| invalid_declaration(app, declared, "工具声明路径不在 Bundle 内或文件不存在"))?;
        plugins.push(load_plugin(app, &bundle, &path)?);
    }
    for service in &app.manifest.services {
        let Some(declared) = service_plugin_path(service) else {
            continue;
        };
        let path = resolve_declaration(&bundle, &declared, ["Contents/MCP", "Contents/Tools"])
            .ok_or_else(|| invalid_declaration(app, &declared, &format!("服务 {} 的插件文件不存在或越界", service.name)))?;
        plugins.push(load_plugin(app, &bundle, &path)?);
    }
    Ok(plugins)
}

fn canonical_bundle_root(app: &EnabledApp) -> Result<PathBuf, ToolError> {
    let metadata = std::fs::symlink_metadata(&app.bundle_path).map_err(|error| {
        invalid_declaration(app, &app.bundle_path.to_string_lossy(), &format!("Bundle 不可访问: {error}"))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid_declaration(
            app,
            &app.bundle_path.to_string_lossy(),
            "Bundle 必须是非符号链接目录",
        ));
    }
    std::fs::canonicalize(&app.bundle_path).map_err(|error| {
        invalid_declaration(app, &app.bundle_path.to_string_lossy(), &format!("Bundle 规范化失败: {error}"))
    })
}

fn invalid_declaration(app: &EnabledApp, path: &str, message: &str) -> ToolError {
    ToolError::InvalidAppPlugin {
        app_id: app.id.clone(),
        path: PathBuf::from(path),
        message: message.to_string(),
    }
}

fn service_plugin_path(service: &AppService) -> Option<String> {
    ["ToolPlugin", "Plugin", "MCP", "Manifest"]
        .iter()
        .find_map(|key| service.properties.get(*key).and_then(|value| value.as_string()).map(str::to_owned))
}

fn load_plugin(app: &EnabledApp, bundle: &Path, path: &Path) -> Result<ToolPlugin, ToolError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        invalid_declaration(app, &path.to_string_lossy(), &format!("读取失败: {error}"))
    })?;
    let mut plugin = ToolPlugin::from_toml_str(&text)
        .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?;
    resolve_transport_paths(&mut plugin, bundle)
        .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?;
    plugin
        .validate()
        .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?;
    Ok(plugin)
}

fn resolve_transport_paths(plugin: &mut ToolPlugin, bundle: &Path) -> Result<(), String> {
    match &mut plugin.transport {
        ToolTransport::McpStdio { command, root, .. } => {
            *command = resolve_stdio_command(bundle, command)?
                .to_str()
                .ok_or_else(|| "工具 command 路径不是合法 UTF-8".to_string())?
                .to_owned();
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
            *bundle_path = resolve_bundle_directory(bundle, bundle_path)?
                .to_str()
                .ok_or_else(|| "工具 Bundle 路径不是合法 UTF-8".to_string())?
                .to_owned();
        }
        ToolTransport::McpHttp { .. } => {}
    }
    Ok(())
}

fn resolve_stdio_command(bundle: &Path, declared: &str) -> Result<PathBuf, String> {
    let path = relative_bundle_path(declared)?;
    let candidate = bundle.join(path);
    let metadata = std::fs::symlink_metadata(&candidate)
        .map_err(|error| format!("工具 command 不可访问: {declared}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(format!("工具 command 必须是 Bundle 内的普通文件: {declared}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return Err(format!("工具 command 不可执行: {declared}"));
        }
    }
    let resolved = std::fs::canonicalize(&candidate)
        .map_err(|error| format!("工具 command 规范化失败: {declared}: {error}"))?;
    if !resolved.starts_with(bundle) {
        return Err(format!("工具 command 越出 Bundle: {declared}"));
    }
    Ok(resolved)
}

fn resolve_bundle_directory(bundle: &Path, declared: &str) -> Result<PathBuf, String> {
    let path = relative_bundle_path(declared)?;
    let candidate = bundle.join(path);
    let metadata = std::fs::symlink_metadata(&candidate)
        .map_err(|error| format!("工具 Bundle 不可访问: {declared}: {error}"))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(format!("工具 Bundle 必须是 Bundle 内的普通目录: {declared}"));
    }
    let resolved = std::fs::canonicalize(&candidate)
        .map_err(|error| format!("工具 Bundle 规范化失败: {declared}: {error}"))?;
    if !resolved.starts_with(bundle) {
        return Err(format!("工具 Bundle 越出 App Bundle: {declared}"));
    }
    Ok(resolved)
}

fn resolve_bundle_path(bundle: &Path, declared: &str) -> Result<PathBuf, String> {
    let path = relative_bundle_path(declared)?;
    let candidate = bundle.join(path);
    let metadata = std::fs::symlink_metadata(&candidate)
        .map_err(|error| format!("Bundle 文件不可访问: {declared}: {error}"))?;
    if metadata.file_type().is_symlink() || !(metadata.is_file() || metadata.is_dir()) {
        return Err(format!("Bundle 文件必须是普通文件或目录: {declared}"));
    }
    let resolved = std::fs::canonicalize(&candidate)
        .map_err(|error| format!("Bundle 路径规范化失败: {declared}: {error}"))?;
    if !resolved.starts_with(bundle) {
        return Err(format!("Bundle 路径越界: {declared}"));
    }
    Ok(resolved)
}

fn relative_bundle_path(declared: &str) -> Result<PathBuf, String> {
    let path = Path::new(declared);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(component, Component::ParentDir | Component::RootDir | Component::Prefix(_))
        })
    {
        return Err(format!("Bundle 内路径必须是相对路径且不能包含 ..: {declared}"));
    }
    Ok(path.to_path_buf())
}

fn resolve_declaration(bundle: &Path, declared: &str, prefixes: [&str; 2]) -> Option<PathBuf> {
    let path = relative_bundle_path(declared).ok()?;
    let mut candidates = Vec::new();
    if declared.starts_with("Contents/") {
        candidates.push(bundle.join(path));
    } else {
        for prefix in prefixes {
            candidates.push(bundle.join(prefix).join(&path));
        }
    }
    candidates.into_iter().find(|candidate| {
        let Ok(metadata) = std::fs::symlink_metadata(candidate) else {
            return false;
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return false;
        }
        std::fs::canonicalize(candidate)
            .map(|resolved| resolved.starts_with(bundle))
            .unwrap_or(false)
    })
}

impl ToolRegistry {
    pub fn load_enabled_apps(&mut self, apps: &[EnabledApp]) -> Result<(), ToolError> {
        self.load_checked_apps(apps, false)
    }

    pub fn load_checked_apps(&mut self, apps: &[EnabledApp], managed: bool) -> Result<(), ToolError> {
        let mut next = self.clone();
        for slot in &next.app_slots {
            next.active_by_slot.remove(slot);
            next.app_metadata.remove(slot);
        }
        next.app_slots.clear();
        for app in apps {
            for plugin in plugins_for_app(app)? {
                let slot = plugin.slot.clone();
                if managed && slot == "kb.docs"
                    && (app.id != "org.rongos.toolsvc" || next.get_slot(&slot).is_some())
                {
                    return Err(ToolError::InvalidAppPlugin {
                        app_id: app.id.clone(),
                        path: app.bundle_path.clone(),
                        message: format!("conflicting slot {slot}"),
                    });
                }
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
