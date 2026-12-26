use crate::baseline;
use crate::openapi::{self, ApprovedMethod, OpenApiApproval, OpenApiContract, SyncOutcome};
use crate::{ToolPlugin, ToolRegistry, ToolRoot, ToolTransport};
use rongos_app::manifest::{AppManifest, AppService};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
    #[serde(default)]
    pub bundle_digest: String,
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
    let previous = BTreeMap::new();
    let loaded = plugins_for_app_with(app, &previous)?;
    Ok(loaded.into_iter().map(|(plugin, _)| plugin).collect())
}

pub(crate) fn plugins_for_app_with(
    app: &EnabledApp,
    previous: &BTreeMap<String, OpenApiContract>,
) -> Result<Vec<(ToolPlugin, Option<OpenApiContract>)>, ToolError> {
    let bundle = canonical_bundle_root(app)?;
    let mut plugins = Vec::new();
    // 同 App 内每加载出一份契约就更新本地基线，后续同槽声明必须与它比较，
    // 不能都拿整批开始前的旧 previous。
    let mut seen = previous.clone();
    for declared in &app.manifest.tools {
        let path = resolve_declaration(&bundle, declared, ["Contents/Tools", "Contents/MCP"])
            .ok_or_else(|| invalid_declaration(app, declared, "工具声明路径不在 Bundle 内或文件不存在"))?;
        let (plugin, contract) = load_plugin(app, &bundle, &path, &seen)?;
        if let Some(contract) = &contract {
            seen.insert(plugin.slot.clone(), contract.clone());
        }
        plugins.push((plugin, contract));
    }
    for service in &app.manifest.services {
        let Some(declared) = service_plugin_path(service) else {
            continue;
        };
        let path = resolve_declaration(&bundle, &declared, ["Contents/MCP", "Contents/Tools"])
            .ok_or_else(|| invalid_declaration(app, &declared, &format!("服务 {} 的插件文件不存在或越界", service.name)))?;
        let (plugin, contract) = load_plugin(app, &bundle, &path, &seen)?;
        if let Some(contract) = &contract {
            seen.insert(plugin.slot.clone(), contract.clone());
        }
        plugins.push((plugin, contract));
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

fn load_plugin(
    app: &EnabledApp,
    bundle: &Path,
    path: &Path,
    previous: &BTreeMap<String, OpenApiContract>,
) -> Result<(ToolPlugin, Option<OpenApiContract>), ToolError> {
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
    let Some(contract) = load_openapi_contract(app, bundle, path, &plugin, previous)? else {
        return Ok((plugin, None));
    };
    let plugin = openapi::apply_contract(plugin, &contract)
        .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?;
    Ok((plugin, Some(contract)))
}

fn sibling_with_suffix(path: &Path, suffix: &str) -> Option<PathBuf> {
    let stem = path.file_stem()?.to_str()?;
    Some(path.with_file_name(format!("{stem}.{suffix}")))
}

fn resolve_sibling_contract_file(
    app: &EnabledApp,
    declaration: &Path,
    bundle: &Path,
    suffix: &str,
) -> Result<Option<PathBuf>, ToolError> {
    let Some(candidate) = sibling_with_suffix(declaration, suffix) else {
        return Ok(None);
    };
    let metadata = match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(invalid_declaration(
                app,
                &declaration.to_string_lossy(),
                &format!("契约文件不可访问 {}: {error}", candidate.display()),
            ))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(invalid_declaration(
            app,
            &declaration.to_string_lossy(),
            &format!("契约文件必须是 Bundle 内的普通文件: {}", candidate.display()),
        ));
    }
    let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
        invalid_declaration(
            app,
            &declaration.to_string_lossy(),
            &format!("契约文件不可访问 {}: {error}", candidate.display()),
        )
    })?;
    if !resolved.starts_with(bundle) {
        return Err(invalid_declaration(
            app,
            &declaration.to_string_lossy(),
            &format!("契约文件越出 Bundle: {}", candidate.display()),
        ));
    }
    Ok(Some(resolved))
}

fn load_openapi_contract(
    app: &EnabledApp,
    bundle: &Path,
    path: &Path,
    plugin: &ToolPlugin,
    previous: &BTreeMap<String, OpenApiContract>,
) -> Result<Option<OpenApiContract>, ToolError> {
    let Some(openapi_path) = resolve_sibling_contract_file(app, path, bundle, "openapi.json")? else {
        if previous.contains_key(&plugin.slot) {
            return Err(invalid_declaration(
                app,
                &path.to_string_lossy(),
                &format!(
                    "contract-removed: 契约文件缺失，已有契约的槽位不得退回无契约插件: {}",
                    plugin.slot
                ),
            ));
        }
        return Ok(None);
    };
    let Some(approval_path) = resolve_sibling_contract_file(app, path, bundle, "approval.json")? else {
        let expected = sibling_with_suffix(path, "approval.json")
            .unwrap_or_else(|| path.to_path_buf());
        return Err(invalid_declaration(
            app,
            &path.to_string_lossy(),
            &format!("unapproved-service: 缺少审批文件 {}", expected.display()),
        ));
    };
    let doc_bytes = std::fs::read(&openapi_path).map_err(|error| {
        invalid_declaration(
            app,
            &path.to_string_lossy(),
            &format!("读取 OpenAPI 契约失败: {error}"),
        )
    })?;
    let document: serde_json::Value = serde_json::from_slice(&doc_bytes).map_err(|error| {
        invalid_declaration(
            app,
            &path.to_string_lossy(),
            &format!("OpenAPI 契约 JSON 非法: {error}"),
        )
    })?;
    let approval_text = std::fs::read_to_string(&approval_path).map_err(|error| {
        invalid_declaration(
            app,
            &path.to_string_lossy(),
            &format!("unapproved-service: 无法读取审批文件: {error}"),
        )
    })?;
    let approval: OpenApiApproval = serde_json::from_str(&approval_text).map_err(|error| {
        invalid_declaration(
            app,
            &path.to_string_lossy(),
            &format!("审批文件 JSON 非法: {error}"),
        )
    })?;
    let contract = match previous.get(&plugin.slot) {
        Some(prev) => match openapi::sync_contract(prev, &document, &approval)
            .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?
        {
            SyncOutcome::Unchanged(contract) | SyncOutcome::Reapproved(contract) => contract,
            SyncOutcome::ChangedSchema(contract) => {
                let changed = changed_operation_ids(prev, &contract);
                let detail = if changed.is_empty() {
                    "spec-digest 变化".to_string()
                } else {
                    changed.join(", ")
                };
                return Err(invalid_declaration(
                    app,
                    &path.to_string_lossy(),
                    &format!("changed-schema: 契约变更未重审 ({detail})"),
                ));
            }
        },
        None => openapi::import(&document, &approval)
            .map_err(|message| invalid_declaration(app, &path.to_string_lossy(), &message))?,
    };
    Ok(Some(contract))
}

fn changed_operation_ids(previous: &OpenApiContract, fresh: &OpenApiContract) -> Vec<String> {
    let tuple = |m: &ApprovedMethod| {
        (
            m.schema_digest.clone(),
            m.timeout_ms,
            m.idempotent,
            m.args_schema.clone(),
        )
    };
    let prev_by_id: BTreeMap<&str, &ApprovedMethod> = previous
        .methods
        .iter()
        .map(|m| (m.operation_id.as_str(), m))
        .collect();
    let fresh_ids: BTreeSet<&str> = fresh
        .methods
        .iter()
        .map(|m| m.operation_id.as_str())
        .collect();
    let mut changed: BTreeSet<String> = BTreeSet::new();
    for m in &fresh.methods {
        match prev_by_id.get(m.operation_id.as_str()) {
            Some(p) if tuple(p) == tuple(m) => {}
            _ => {
                changed.insert(m.operation_id.clone());
            }
        }
    }
    for m in &previous.methods {
        if !fresh_ids.contains(m.operation_id.as_str()) {
            changed.insert(m.operation_id.clone());
        }
    }
    changed.into_iter().collect()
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
        let seeds: BTreeMap<String, baseline::BaselineEntry> = self
            .openapi
            .iter()
            .filter_map(|(slot, contract)| {
                let metadata = self.app_metadata.get(slot)?;
                Some((
                    slot.clone(),
                    baseline::BaselineEntry {
                        app_id: metadata.app_id.clone(),
                        contract: contract.clone(),
                    },
                ))
            })
            .collect();
        self.load_checked_apps_with_prior(apps, managed, &seeds)
    }

    pub fn load_checked_apps_with_prior(
        &mut self,
        apps: &[EnabledApp],
        managed: bool,
        prior_seeds: &BTreeMap<String, baseline::BaselineEntry>,
    ) -> Result<(), ToolError> {
        let mut next = self.clone();
        // 上一份已加载契约作为同步基线：既支持同一注册表实例连续重载，
        // 也支持 daemon 从 `load_sources` 新建注册表时传入持久基线/self.tools 契约。
        let mut prior = prior_seeds.clone();
        for slot in &next.app_slots {
            next.active_by_slot.remove(slot);
            next.app_metadata.remove(slot);
            next.openapi.remove(slot);
        }
        next.app_slots.clear();
        for app in apps {
            // 基线按 app_id 作用域参与比较：跨 App 换槽按新接入处理。
            let scoped: BTreeMap<String, OpenApiContract> = prior
                .iter()
                .filter(|(_, entry)| entry.app_id == app.id)
                .map(|(slot, entry)| (slot.clone(), entry.contract.clone()))
                .collect();
            for (plugin, contract) in plugins_for_app_with(app, &scoped)? {
                let slot = plugin.slot.clone();
                if contract.is_none() {
                    if let Some(entry) = prior.get(&slot) {
                        if entry.app_id == app.id {
                            return Err(ToolError::InvalidAppPlugin {
                                app_id: app.id.clone(),
                                path: app.bundle_path.clone(),
                                message: format!(
                                    "contract-removed: 无契约声明覆盖本 App 已有契约的槽位: {slot}"
                                ),
                            });
                        }
                        // 跨 App 换槽：旧 App 基线不再参与后续比较（9.04 语义）。
                        prior.remove(&slot);
                    }
                }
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
                if let Some(contract) = contract {
                    prior.insert(
                        slot.clone(),
                        baseline::BaselineEntry {
                            app_id: app.id.clone(),
                            contract: contract.clone(),
                        },
                    );
                    next.openapi.insert(slot.clone(), contract);
                }
                next.app_slots.insert(slot.clone());
                next.app_metadata.insert(
                    slot.clone(),
                    AppPluginMetadata {
                        bundle_digest: app.digest.clone(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::ApprovalState;
    use crate::MethodKind;
    use rongos_app::Bundle;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_root() -> PathBuf {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            ^ u128::from(NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(format!("rongos-toolbus-apps-openapi-{id}"));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn widgets_doc(extra_color: bool) -> Value {
        let mut body_props = serde_json::Map::new();
        body_props.insert("name".into(), json!({ "type": "string" }));
        if extra_color {
            body_props.insert("color".into(), json!({ "type": "string" }));
        }
        json!({
            "openapi": "3.0.3",
            "info": { "title": "widgets", "version": "1.0.0" },
            "servers": [{ "url": "https://api.example.test/v1" }],
            "paths": {
                "/widgets": {
                    "get": {
                        "operationId": "list_widgets",
                        "x-timeout-ms": 2000,
                        "x-idempotent": true
                    },
                    "post": {
                        "operationId": "create_widget",
                        "x-timeout-ms": 5000,
                        "x-idempotent": false,
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "additionalProperties": false,
                                        "properties": body_props
                                    }
                                }
                            }
                        }
                    }
                }
            }
        })
    }

    fn write_bundle(root: &Path, doc: &Value, approval_state: Option<&str>) -> EnabledApp {
        let bundle = root.join("Widgets.app");
        let contents = bundle.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::create_dir_all(contents.join("MCP")).unwrap();
        std::fs::write(contents.join("MacOS/server"), b"#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(contents.join("MacOS/server")).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(contents.join("MacOS/server"), permissions).unwrap();
        }
        std::fs::write(
            contents.join("MCP/widgets.toml"),
            r#"
id = "widgets-mcp"
name = "Widgets MCP"
stage = "dev_build"
slot = "mcp.widgets"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "Contents/MacOS/server"
root = "workspace"

[[methods]]
name = "list_widgets"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false

[[methods]]
name = "create_widget"
kind = "write"

[methods.args_schema]
type = "object"
additionalProperties = false
"#,
        )
        .unwrap();
        std::fs::write(
            contents.join("MCP/widgets.openapi.json"),
            serde_json::to_vec_pretty(doc).unwrap(),
        )
        .unwrap();
        let approval = match approval_state {
            Some(state) => json!({
                "service": "widgets",
                "methods": ["list_widgets", "create_widget"],
                "state": state
            }),
            None => json!({
                "service": "widgets",
                "methods": ["list_widgets", "create_widget"]
            }),
        };
        std::fs::write(
            contents.join("MCP/widgets.approval.json"),
            serde_json::to_vec_pretty(&approval).unwrap(),
        )
        .unwrap();
        let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.widgets</string>
<key>CFBundleName</key><string>Widgets</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>aarch64</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/server</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSTools</key><array><string>Contents/MCP/widgets.toml</string></array>
<key>RongOSServices</key><array/>
</dict></plist>"#;
        std::fs::write(
            contents.join("Info.plist"),
            info.replace("aarch64", std::env::consts::ARCH),
        )
        .unwrap();
        let opened = Bundle::open(&bundle).unwrap();
        EnabledApp {
            id: opened.manifest().id.clone(),
            version: opened.manifest().version.clone(),
            architecture: std::env::consts::ARCH.into(),
            digest: opened.content_digest().unwrap(),
            bundle_path: bundle,
            manifest: opened.manifest().clone(),
        }
    }

    #[test]
    fn plugins_for_app_applies_approved_openapi_contract() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let plugins = plugins_for_app(&app).unwrap();
        assert_eq!(plugins.len(), 1);
        let plugin = &plugins[0];
        assert_eq!(plugin.slot, "mcp.widgets");
        assert_eq!(plugin.version, "rev1");
        assert!(!plugin.policy.read_only);
        assert!(plugin.policy.requires_approval);
        assert_eq!(plugin.policy.default_wall_ms, 5000);
        let names: Vec<&str> = plugin.methods.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["create_widget", "list_widgets"]);
        assert_eq!(plugin.methods[0].kind, MethodKind::Write);
        assert_eq!(plugin.methods[1].kind, MethodKind::Read);
        assert_eq!(plugin.methods[0].args_schema["required"], json!(["name"]));
        assert_eq!(plugin.methods[0].args_schema["properties"]["name"]["type"], json!("string"));

        // 缺少同目录审批文件必须在加载期拒绝
        std::fs::remove_file(app.bundle_path.join("Contents/MCP/widgets.approval.json")).unwrap();
        let err = plugins_for_app(&app).unwrap_err().to_string();
        assert!(err.contains("unapproved-service:"), "{err}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn load_checked_apps_blocks_changed_schema_until_reapproved() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let mut registry = ToolRegistry::default();
        registry.load_checked_apps(std::slice::from_ref(&app), false).unwrap();

        let contract = registry.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(contract.revision, 1);
        assert_eq!(contract.state, ApprovalState::Approved);
        assert!(contract.admit("list_widgets"));
        assert!(!contract.admit("extra"));
        assert_eq!(registry.get_slot("mcp.widgets").unwrap().version, "rev1");

        let before = registry.clone();
        // 文档变更但审批仍是 approved：必须阻断且注册表不变
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.openapi.json"),
            serde_json::to_vec_pretty(&widgets_doc(true)).unwrap(),
        )
        .unwrap();
        let err = registry
            .load_checked_apps(std::slice::from_ref(&app), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");
        assert!(err.contains("create_widget"), "{err}");
        assert_eq!(registry, before);
        let old = registry.contract_for_slot("mcp.widgets").unwrap();
        assert!(old.admit("list_widgets"));
        assert_eq!(old.revision, 1);

        // 重审后版本递增并替换旧契约（reapproved 必须绑定新文档摘要）
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.approval.json"),
            serde_json::to_vec_pretty(&json!({
                "service": "widgets",
                "methods": ["list_widgets", "create_widget"],
                "state": "reapproved",
                "spec_digest": openapi::contract_spec_digest(&widgets_doc(true)).unwrap(),
                "revision": 2
            }))
            .unwrap(),
        )
        .unwrap();
        registry.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        let contract = registry.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(contract.revision, 2);
        assert_eq!(contract.state, ApprovalState::Reapproved);
        assert!(contract.admit("list_widgets"));
        let plugin = registry.get_slot("mcp.widgets").unwrap();
        assert_eq!(plugin.version, "rev2");
        let create = plugin.methods.iter().find(|m| m.name == "create_widget").unwrap();
        assert_eq!(create.args_schema["properties"]["color"]["type"], json!("string"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reload_with_prior_enforces_changed_schema_and_restores_reapproved() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let mut registry_a = ToolRegistry::default();
        registry_a.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        assert_eq!(
            registry_a.contract_for_slot("mcp.widgets").unwrap().revision,
            1
        );

        // 新注册表（模拟 load_sources 后的空注册表）：传入上一份契约作为 prior
        let mut registry_b = ToolRegistry::default();
        let before = registry_b.clone();
        let seeds = baseline::baseline_from_registry(&registry_a);
        let changed = widgets_doc(true);
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.openapi.json"),
            serde_json::to_vec_pretty(&changed).unwrap(),
        )
        .unwrap();
        let err = registry_b
            .load_checked_apps_with_prior(std::slice::from_ref(&app), false, &seeds.contracts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");
        assert_eq!(registry_b, before);
        assert!(registry_b.get_slot("mcp.widgets").is_none());

        // 审批改为 reapproved + 绑定新文档摘要 + revision 2 → 重载成功
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.approval.json"),
            serde_json::to_vec_pretty(&json!({
                "service": "widgets",
                "methods": ["list_widgets", "create_widget"],
                "state": "reapproved",
                "spec_digest": openapi::contract_spec_digest(&changed).unwrap(),
                "revision": 2
            }))
            .unwrap(),
        )
        .unwrap();
        registry_b
            .load_checked_apps_with_prior(std::slice::from_ref(&app), false, &seeds.contracts)
            .unwrap();
        let contract = registry_b.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(contract.revision, 2);
        assert_eq!(contract.state, ApprovalState::Reapproved);
        assert_eq!(registry_b.get_slot("mcp.widgets").unwrap().version, "rev2");

        // 再换一个空注册表（模拟进程重启）：reapproved + 摘要一致可直接导入
        let mut registry_c = ToolRegistry::default();
        registry_c.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        let restored = registry_c.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(restored.revision, 2);
        assert_eq!(restored.state, ApprovalState::Reapproved);
        assert_eq!(registry_c.get_slot("mcp.widgets").unwrap().version, "rev2");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn same_app_duplicate_slot_compares_second_contract_against_first() {
        let root = temp_root();
        let mut app = write_bundle(&root, &widgets_doc(false), None);
        let mcp = app.bundle_path.join("Contents/MCP");
        std::fs::write(
            mcp.join("widgets_dup.toml"),
            r#"
id = "widgets-mcp-dup"
name = "Widgets MCP Duplicate"
stage = "dev_build"
slot = "mcp.widgets"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "Contents/MacOS/server"
root = "workspace"

[[methods]]
name = "list_widgets"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false

[[methods]]
name = "create_widget"
kind = "write"

[methods.args_schema]
type = "object"
additionalProperties = false
"#,
        )
        .unwrap();
        std::fs::write(
            mcp.join("widgets_dup.openapi.json"),
            serde_json::to_vec_pretty(&widgets_doc(true)).unwrap(),
        )
        .unwrap();
        std::fs::write(
            mcp.join("widgets_dup.approval.json"),
            serde_json::to_vec_pretty(&json!({
                "service": "widgets",
                "methods": ["list_widgets", "create_widget"]
            }))
            .unwrap(),
        )
        .unwrap();
        let info_path = app.bundle_path.join("Contents/Info.plist");
        let info = std::fs::read_to_string(&info_path).unwrap();
        let updated = info.replace(
            "<string>Contents/MCP/widgets.toml</string></array>",
            "<string>Contents/MCP/widgets.toml</string><string>Contents/MCP/widgets_dup.toml</string></array>",
        );
        assert_ne!(updated, info, "Info.plist 必须加入第二份工具声明");
        std::fs::write(&info_path, updated).unwrap();
        let reopened = Bundle::open(&app.bundle_path).unwrap();
        app = EnabledApp {
            id: reopened.manifest().id.clone(),
            version: reopened.manifest().version.clone(),
            architecture: std::env::consts::ARCH.into(),
            digest: reopened.content_digest().unwrap(),
            bundle_path: app.bundle_path.clone(),
            manifest: reopened.manifest().clone(),
        };

        let mut registry = ToolRegistry::default();
        let err = registry
            .load_checked_apps(std::slice::from_ref(&app), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");
        assert!(registry.get_slot("mcp.widgets").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn contract_files_must_be_regular_files_inside_bundle() {
        use std::os::unix::fs::symlink;
        let outside_dir = temp_root();
        let outside = outside_dir.join("outside.json");
        std::fs::write(&outside, b"{}").unwrap();

        // 悬空符号链接 openapi.json：不得静默按无契约加载
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let openapi = app.bundle_path.join("Contents/MCP/widgets.openapi.json");
        std::fs::remove_file(&openapi).unwrap();
        symlink(root.join("missing-target.json"), &openapi).unwrap();
        let err = plugins_for_app(&app).unwrap_err().to_string();
        assert!(err.contains("契约文件必须是 Bundle 内的普通文件"), "{err}");
        std::fs::remove_dir_all(root).unwrap();

        // openapi.json 为指向 Bundle 外的符号链接
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let openapi = app.bundle_path.join("Contents/MCP/widgets.openapi.json");
        std::fs::remove_file(&openapi).unwrap();
        symlink(&outside, &openapi).unwrap();
        let err = plugins_for_app(&app).unwrap_err().to_string();
        assert!(err.contains("契约文件必须是 Bundle 内的普通文件"), "{err}");
        std::fs::remove_dir_all(root).unwrap();

        // approval.json 为符号链接
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let approval = app.bundle_path.join("Contents/MCP/widgets.approval.json");
        std::fs::remove_file(&approval).unwrap();
        symlink(&outside, &approval).unwrap();
        let err = plugins_for_app(&app).unwrap_err().to_string();
        assert!(err.contains("契约文件必须是 Bundle 内的普通文件"), "{err}");
        std::fs::remove_dir_all(root).unwrap();

        // openapi.json 为目录
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let openapi = app.bundle_path.join("Contents/MCP/widgets.openapi.json");
        std::fs::remove_file(&openapi).unwrap();
        std::fs::create_dir(&openapi).unwrap();
        let err = plugins_for_app(&app).unwrap_err().to_string();
        assert!(err.contains("契约文件必须是 Bundle 内的普通文件"), "{err}");
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(outside_dir).unwrap();
    }

    #[test]
    fn changed_schema_without_method_diff_reports_spec_digest_change() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let mut registry = ToolRegistry::default();
        registry.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        let mut doc = widgets_doc(false);
        doc["info"]["version"] = json!("2.0.0");
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.openapi.json"),
            serde_json::to_vec_pretty(&doc).unwrap(),
        )
        .unwrap();
        let err = registry
            .load_checked_apps(std::slice::from_ref(&app), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");
        assert!(err.contains("spec-digest 变化"), "{err}");
        assert!(!err.contains("()"), "{err}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn removing_contract_file_is_rejected_and_keeps_registry() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let mut registry = ToolRegistry::default();
        registry.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        let before = registry.clone();
        assert!(registry.contract_for_slot("mcp.widgets").unwrap().admit("list_widgets"));

        // 删除 openapi.json：已有契约的槽位不得静默退回无契约插件
        std::fs::remove_file(app.bundle_path.join("Contents/MCP/widgets.openapi.json")).unwrap();
        let err = registry
            .load_checked_apps(std::slice::from_ref(&app), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("contract-removed:"), "{err}");
        assert!(err.contains("mcp.widgets"), "{err}");
        assert_eq!(registry, before, "失败后注册表不变");
        assert!(registry.contract_for_slot("mcp.widgets").unwrap().admit("list_widgets"));
        std::fs::remove_dir_all(root).unwrap();
    }

    fn add_second_tool_declaration(app: &EnabledApp, second_file: &str) -> EnabledApp {
        let mcp = app.bundle_path.join("Contents/MCP");
        std::fs::write(
            mcp.join(second_file),
            r#"
id = "widgets-mcp-dup"
name = "Widgets MCP Duplicate"
stage = "dev_build"
slot = "mcp.widgets"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "Contents/MacOS/server"
root = "workspace"

[[methods]]
name = "list_widgets"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false

[[methods]]
name = "create_widget"
kind = "write"

[methods.args_schema]
type = "object"
additionalProperties = false
"#,
        )
        .unwrap();
        let info_path = app.bundle_path.join("Contents/Info.plist");
        let info = std::fs::read_to_string(&info_path).unwrap();
        let updated = info.replace(
            "<string>Contents/MCP/widgets.toml</string></array>",
            &format!(
                "<string>Contents/MCP/widgets.toml</string><string>Contents/MCP/{second_file}</string></array>"
            ),
        );
        assert_ne!(updated, info, "Info.plist 必须加入第二份工具声明");
        std::fs::write(&info_path, updated).unwrap();
        let reopened = Bundle::open(&app.bundle_path).unwrap();
        EnabledApp {
            id: reopened.manifest().id.clone(),
            version: reopened.manifest().version.clone(),
            architecture: std::env::consts::ARCH.into(),
            digest: reopened.content_digest().unwrap(),
            bundle_path: app.bundle_path.clone(),
            manifest: reopened.manifest().clone(),
        }
    }

    #[test]
    fn same_app_contractless_duplicate_slot_is_rejected() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        // 同 App 第二份声明同 slot 但没有 openapi/approval 文件
        let app = add_second_tool_declaration(&app, "widgets_nocontract.toml");
        let mut registry = ToolRegistry::default();
        let before = registry.clone();
        let err = registry
            .load_checked_apps(std::slice::from_ref(&app), false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("contract-removed:"), "{err}");
        assert!(err.contains("mcp.widgets"), "{err}");
        assert_eq!(registry, before, "失败后注册表不变");
        assert!(registry.contract_for_slot("mcp.widgets").is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    fn write_foreign_bundle(
        root: &Path,
        dir_name: &str,
        app_id: &str,
        doc: Option<&Value>,
    ) -> EnabledApp {
        let bundle = root.join(dir_name);
        let contents = bundle.join("Contents");
        std::fs::create_dir_all(contents.join("MacOS")).unwrap();
        std::fs::create_dir_all(contents.join("MCP")).unwrap();
        std::fs::write(contents.join("MacOS/server"), b"#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(contents.join("MacOS/server")).unwrap().permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(contents.join("MacOS/server"), permissions).unwrap();
        }
        std::fs::write(
            contents.join("MCP/widgets.toml"),
            r#"
id = "widgets-mcp"
name = "Widgets MCP"
stage = "dev_build"
slot = "mcp.widgets"
version = "0.1.0"

[transport]
kind = "mcp_stdio"
command = "Contents/MacOS/server"
root = "workspace"

[[methods]]
name = "list_widgets"
kind = "read"

[methods.args_schema]
type = "object"
additionalProperties = false

[[methods]]
name = "create_widget"
kind = "write"

[methods.args_schema]
type = "object"
additionalProperties = false
"#,
        )
        .unwrap();
        if let Some(doc) = doc {
            std::fs::write(
                contents.join("MCP/widgets.openapi.json"),
                serde_json::to_vec_pretty(doc).unwrap(),
            )
            .unwrap();
            std::fs::write(
                contents.join("MCP/widgets.approval.json"),
                serde_json::to_vec_pretty(&json!({
                    "service": "widgets",
                    "methods": ["list_widgets", "create_widget"]
                }))
                .unwrap(),
            )
            .unwrap();
        }
        let info = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{app_id}</string>
<key>CFBundleName</key><string>Other</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>aarch64</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/server</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSTools</key><array><string>Contents/MCP/widgets.toml</string></array>
<key>RongOSServices</key><array/>
</dict></plist>"#
        )
        .replace("aarch64", std::env::consts::ARCH);
        std::fs::write(contents.join("Info.plist"), info).unwrap();
        let opened = Bundle::open(&bundle).unwrap();
        EnabledApp {
            id: opened.manifest().id.clone(),
            version: opened.manifest().version.clone(),
            architecture: std::env::consts::ARCH.into(),
            digest: opened.content_digest().unwrap(),
            bundle_path: bundle,
            manifest: opened.manifest().clone(),
        }
    }

    #[test]
    fn baseline_seeds_are_scoped_by_app_id_and_survive_restart_and_disable() {
        let root = temp_root();
        let app = write_bundle(&root, &widgets_doc(false), None);
        let mut registry_a = ToolRegistry::default();
        registry_a.load_checked_apps(std::slice::from_ref(&app), false).unwrap();
        let seeds = baseline::baseline_from_registry(&registry_a);
        assert_eq!(seeds.contracts["mcp.widgets"].app_id, "org.example.widgets");
        assert_eq!(seeds.contracts["mcp.widgets"].contract.revision, 1);

        // 跨实例（模拟重启）+ 持久种子：改文档 + approved 无摘要 → 阻断且新注册表不变
        let changed = widgets_doc(true);
        std::fs::write(
            app.bundle_path.join("Contents/MCP/widgets.openapi.json"),
            serde_json::to_vec_pretty(&changed).unwrap(),
        )
        .unwrap();
        let mut registry_b = ToolRegistry::default();
        let before = registry_b.clone();
        let err = registry_b
            .load_checked_apps_with_prior(std::slice::from_ref(&app), false, &seeds.contracts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");
        assert_eq!(registry_b, before);
        assert!(registry_a.contract_for_slot("mcp.widgets").unwrap().admit("list_widgets"));

        // 禁用（apps 空）不丢 seed；重新启用到未重审变更仍阻断
        let mut registry_disabled = ToolRegistry::default();
        registry_disabled
            .load_checked_apps_with_prior(&[], false, &seeds.contracts)
            .unwrap();
        assert!(registry_disabled.contract_for_slot("mcp.widgets").is_none());
        let err = registry_disabled
            .load_checked_apps_with_prior(std::slice::from_ref(&app), false, &seeds.contracts)
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed-schema:"), "{err}");

        // app_id 不匹配的 seed 不参与比较：同一份变更文档按全新接入
        let mut foreign_seeds = seeds.clone();
        foreign_seeds.contracts.get_mut("mcp.widgets").unwrap().app_id = "org.example.other".into();
        let mut registry_c = ToolRegistry::default();
        registry_c
            .load_checked_apps_with_prior(std::slice::from_ref(&app), false, &foreign_seeds.contracts)
            .unwrap();
        let contract = registry_c.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(contract.revision, 1);
        assert_eq!(contract.state, ApprovalState::Approved);
        assert!(contract.admit("list_widgets"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cross_app_slot_replacement_without_contract_is_treated_as_fresh() {
        let root = temp_root();
        let app_a = write_bundle(&root, &widgets_doc(false), None);
        let app_b = write_foreign_bundle(&root, "Other.app", "org.example.other", None);
        let mut registry_a = ToolRegistry::default();
        registry_a.load_checked_apps(std::slice::from_ref(&app_a), false).unwrap();
        let seeds = baseline::baseline_from_registry(&registry_a);
        assert_eq!(seeds.contracts["mcp.widgets"].app_id, "org.example.widgets");

        // App A 不在重载集合、App B 同 slot 无契约 → 允许注册，契约槽位为空
        let mut registry_b = ToolRegistry::default();
        registry_b
            .load_checked_apps_with_prior(std::slice::from_ref(&app_b), false, &seeds.contracts)
            .unwrap();
        assert!(registry_b.get_slot("mcp.widgets").is_some());
        assert!(registry_b.contract_for_slot("mcp.widgets").is_none());
        assert_eq!(
            registry_b.app_metadata_for_slot("mcp.widgets").unwrap().app_id,
            "org.example.other"
        );

        // B 后续带契约版本（文档与 A 不同）按全新接入，不与 A 旧契约比较
        let app_b_contract = write_foreign_bundle(
            &root,
            "Other2.app",
            "org.example.other",
            Some(&widgets_doc(true)),
        );
        let mut registry_c = ToolRegistry::default();
        registry_c
            .load_checked_apps_with_prior(std::slice::from_ref(&app_b_contract), false, &seeds.contracts)
            .unwrap();
        let contract = registry_c.contract_for_slot("mcp.widgets").unwrap();
        assert_eq!(contract.revision, 1);
        assert_eq!(contract.state, ApprovalState::Approved);
        assert!(contract.admit("list_widgets"));
        assert_eq!(
            registry_c.app_metadata_for_slot("mcp.widgets").unwrap().app_id,
            "org.example.other"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
