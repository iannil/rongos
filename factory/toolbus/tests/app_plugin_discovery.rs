use factory_toolbus::apps::EnabledApp;
use factory_toolbus::proxy::{ToolExecError, ToolExecutor, ToolProxyEngine};
use factory_toolbus::{ToolProxyRequest, ToolRegistry, ToolTransport};
use rongos_app::Bundle;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn temp_root() -> PathBuf {
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        ^ u128::from(NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed));
    let path = std::env::temp_dir().join(format!("rongos-toolbus-app-discovery-{id}"));
    fs::create_dir_all(&path).unwrap();
    path
}

fn write_bundle(root: &Path) -> EnabledApp {
    let bundle = root.join("Example.app");
    let contents = bundle.join("Contents");
    fs::create_dir_all(contents.join("MacOS")).unwrap();
    fs::create_dir_all(contents.join("Tools")).unwrap();
    fs::create_dir_all(contents.join("MCP")).unwrap();
    fs::write(contents.join("MacOS/server"), b"#!/bin/sh\n").unwrap();
    let mut permissions = fs::metadata(contents.join("MacOS/server")).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o755);
    }
    fs::set_permissions(contents.join("MacOS/server"), permissions).unwrap();
    fs::write(
        contents.join("Tools/git.toml"),
        r#"
 id = "git"
 name = "Git tools"
 stage = "dev_build"
 slot = "scm.git"
 version = "1.2.3"

 [transport]
 kind = "mcp_stdio"
 command = "Contents/MacOS/server"
 root = "workspace"

 [policy]
 default_wall_ms = 1234

 [[methods]]
 name = "status"
 kind = "read"

 [methods.args_schema]
 type = "object"
 additionalProperties = false
 "#,
    )
    .unwrap();
    fs::write(
        contents.join("MCP/service.toml"),
        r#"
id = "kb-service"
name = "Knowledge service"
stage = "dev_build"
slot = "kb.docs"
version = "2.0.0"

[transport]
kind = "mcp_http"
url = "https://mcp.example.test/service"

[policy]
default_wall_ms = 2222

[[methods]]
name = "search"
kind = "read"
url_args = ["url"]
url_allowlist = ["https://docs.example.test/"]

[methods.args_schema]
type = "object"
additionalProperties = false

[methods.args_schema.properties.url]
type = "string"
"#,
    )
    .unwrap();
    let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.tools</string>
<key>CFBundleName</key><string>Example Tools</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>RAPP</string>
<key>RongOSArchitectures</key><array><string>aarch64</string></array>
<key>RongOSMainExecutable</key><string>Contents/MacOS/server</string>
<key>RongOSCapabilities</key><array/>
<key>RongOSTools</key><array><string>Contents/Tools/git.toml</string></array>
<key>RongOSServices</key><array><dict><key>Name</key><string>kb-service</string><key>MCP</key><string>Contents/MCP/service.toml</string></dict></array>
</dict></plist>"#;
    fs::write(contents.join("Info.plist"), info.replace("aarch64", std::env::consts::ARCH)).unwrap();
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
fn loads_tool_declarations_with_bundle_paths_and_app_metadata() {
    let root = temp_root();
    let app = write_bundle(&root);
    let mut registry = ToolRegistry::default();

    registry.load_enabled_apps(&[app]).unwrap();

    let plugin = registry.get_slot("scm.git").unwrap();
    assert_eq!(plugin.id, "git");
    assert_eq!(plugin.version, "1.2.3");
    assert_eq!(plugin.policy.default_wall_ms, 1234);
    match &plugin.transport {
        ToolTransport::McpStdio { command, root, .. } => {
            assert!(Path::new(command).is_absolute());
            assert_eq!(root, &factory_toolbus::ToolRoot::Workspace);
        }
        other => panic!("unexpected transport: {other:?}"),
    }
    let service = registry.get_slot("kb.docs").unwrap();
    assert_eq!(service.id, "kb-service");
    assert_eq!(service.policy.default_wall_ms, 2222);
    match &service.transport {
        ToolTransport::McpHttp { url, .. } => assert_eq!(url, "https://mcp.example.test/service"),
        other => panic!("unexpected service transport: {other:?}"),
    }
    let metadata = registry.app_metadata_for_slot("scm.git").unwrap();
    assert_eq!(metadata.app_id, "org.example.tools");
    assert_eq!(metadata.app_version, "1.0.0");
    assert_eq!(metadata.plugin_id, "git");

    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rejects_absolute_traversal_and_non_regular_app_stdio_commands() {
    for command in [
        "/bin/echo",
        "Contents/Tools/../MacOS/server",
        "Contents/Tools",
    ] {
        let root = temp_root();
        let app = write_bundle(&root);
        let plugin_path = app.bundle_path.join("Contents/Tools/git.toml");
        let text = fs::read_to_string(&plugin_path).unwrap();
        fs::write(plugin_path, text.replace("Contents/MacOS/server", command)).unwrap();
        let mut registry = ToolRegistry::default();

        assert!(registry.load_enabled_apps(&[app]).is_err(), "command {command} must be rejected");
        assert!(registry.get_slot("scm.git").is_none());

        fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn managed_kb_rejects_foreign_and_duplicate_declarations_atomically() {
    let root = temp_root();
    let foreign = write_bundle(&root);
    let mut owner = foreign.clone();
    owner.id = "org.rongos.toolsvc".into();
    owner.manifest.id = owner.id.clone();
    let mut registry = ToolRegistry::default();
    registry.load_checked_apps(&[owner.clone()], true).unwrap();
    let before = registry.clone();
    owner.version = "2.0.0".into();
    owner.manifest.tools.push("Contents/MCP/service.toml".into());
    for app in [foreign, owner] {
        let error = registry.load_checked_apps(std::slice::from_ref(&app), true).unwrap_err();
        assert!(error.to_string().contains("conflicting slot kb.docs"), "{error}");
        assert!(error.to_string().contains(&app.bundle_path.display().to_string()));
        assert_eq!(registry, before);
        let mut legacy = ToolRegistry::default();
        legacy.load_enabled_apps(&[app]).unwrap();
        assert!(legacy.get_slot("kb.docs").is_some());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn managed_kb_allows_unrelated_slot_replacement() {
    let root = temp_root();
    let mut app = write_bundle(&root);
    app.manifest.services.clear();
    let mut replacement = app.clone();
    replacement.version = "2.0.0".into();
    let mut registry = ToolRegistry::default();
    registry.load_checked_apps(&[app, replacement], true).unwrap();
    assert_eq!(registry.app_metadata_for_slot("scm.git").unwrap().app_version, "2.0.0");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_app_plugin_load_leaves_existing_registry_unchanged() {
    let root = temp_root();
    let mut app = write_bundle(&root);
    app.manifest.tools = vec!["Contents/Tools/missing.toml".into()];
    let mut registry = ToolRegistry::default();
    let before = registry.clone();

    assert!(registry.load_enabled_apps(&[app]).is_err());
    assert_eq!(registry, before);

    fs::remove_dir_all(root).unwrap();
}

struct NoopExecutor;

impl ToolExecutor for NoopExecutor {
    fn execute(
        &self,
        _plugin: &factory_toolbus::ToolPlugin,
        _method: &str,
        _arguments: &serde_json::Value,
        _root: Option<&Path>,
    ) -> Result<serde_json::Value, ToolExecError> {
        Ok(serde_json::json!({"ok": true}))
    }
}

#[test]
fn bound_plugin_audit_identity_survives_registry_reload() {
    let first_root = temp_root();
    let first_app = write_bundle(&first_root);
    let mut registry = ToolRegistry::default();
    registry.load_enabled_apps(&[first_app.clone()]).unwrap();
    let identity = serde_json::to_value(registry.app_metadata_for_slot("scm.git").unwrap()).unwrap();
    assert_eq!(identity["bundle_digest"], first_app.digest);
    let bound = [("scm.git".into(), registry.get_slot("scm.git").unwrap().clone())]
        .into_iter()
        .collect();
    let metadata = [("scm.git".into(), factory_toolbus::AppPluginMetadata {
        bundle_digest: first_app.digest.clone(),
        app_id: first_app.id.clone(),
        app_version: first_app.version.clone(),
        plugin_id: "git".into(),
    })]
    .into_iter()
    .collect();
    let mut proxy = ToolProxyEngine::new(NoopExecutor);
    proxy.grant_bound_with_metadata(7, ["scm.git".into()], first_root.clone(), bound, metadata);

    let second_root = temp_root();
    let mut second_app = write_bundle(&second_root);
    second_app.version = "9.9.9".into();
    registry.load_enabled_apps(&[second_app]).unwrap();

    let denied = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 7,
            slot: "scm.git".into(),
            method: "missing".into(),
            arguments: serde_json::json!({}),
        },
    );
    assert!(matches!(denied, factory_toolbus::ToolProxyResponse::Err { .. }));
    let denied_audit = proxy.audit_log.last().unwrap();
    assert_eq!(denied_audit.app_id.as_deref(), Some(first_app.id.as_str()));
    assert_eq!(denied_audit.app_version.as_deref(), Some(first_app.version.as_str()));

    let completed = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 7,
            slot: "scm.git".into(),
            method: "status".into(),
            arguments: serde_json::json!({}),
        },
    );
    assert!(matches!(completed, factory_toolbus::ToolProxyResponse::Result { .. }));
    let completed_audit = proxy.audit_log.last().unwrap();
    assert_eq!(completed_audit.app_id.as_deref(), Some(first_app.id.as_str()));
    assert_eq!(completed_audit.app_version.as_deref(), Some(first_app.version.as_str()));

    fs::remove_dir_all(first_root).unwrap();
    fs::remove_dir_all(second_root).unwrap();
}

#[test]
fn tool_proxy_audit_includes_app_identity_without_arguments() {
    let root = temp_root();
    let app = write_bundle(&root);
    let mut registry = ToolRegistry::default();
    registry.load_enabled_apps(&[app]).unwrap();
    let mut proxy = ToolProxyEngine::new(NoopExecutor);
    proxy.grant(7, ["scm.git".into()], root.clone());

    let response = proxy.handle(
        &registry,
        ToolProxyRequest::Invoke {
            aid: 7,
            slot: "scm.git".into(),
            method: "missing".into(),
            arguments: serde_json::json!({"secret": "do-not-log"}),
        },
    );

    assert!(matches!(response, factory_toolbus::ToolProxyResponse::Err { .. }));
    let audit = proxy.audit_log.last().unwrap();
    assert_eq!(audit.app_id.as_deref(), Some("org.example.tools"));
    assert_eq!(audit.app_version.as_deref(), Some("1.0.0"));
    assert_eq!(audit.plugin_id, "git");
    assert!(!serde_json::to_string(audit).unwrap().contains("do-not-log"));

    fs::remove_dir_all(root).unwrap();
}
