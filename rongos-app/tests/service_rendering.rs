use plist::{Dictionary, Value};
use rongos_app::capability::{CapabilityAuthorization, CapabilityGrant, CapabilityName};
use rongos_app::error::AppError;
use rongos_app::manifest::{AppManifest, AppService};
use rongos_app::paths::AppPaths;
use rongos_app::service::ServiceUnit;
use std::path::Path;

fn manifest_with_capabilities(capabilities: &[(&str, CapabilityAuthorization)]) -> AppManifest {
    AppManifest {
        id: "org.example.service".to_string(),
        name: "Service App".to_string(),
        version: "1.0.0".to_string(),
        package_type: "APPL".to_string(),
        architectures: vec!["x86_64".to_string()],
        main_executable: "app".to_string(),
        capabilities: capabilities
            .iter()
            .map(|(name, authorization)| {
                CapabilityGrant::new(CapabilityName::parse(name).unwrap(), *authorization)
            })
            .collect(),
        dependencies: Vec::new(),
        conflicts: Vec::new(),
        services: Vec::new(),
        tools: Vec::new(),
        agents: Vec::new(),
        skills: Vec::new(),
        rules: Vec::new(),
        config_schema: None,
        health_check: None,
        default_quota: None,
        content_digest: None,
        signature: None,
    }
}

fn service(properties: &[(&str, Value)]) -> AppService {
    let mut values = Dictionary::new();
    values.insert("name".to_string(), Value::String("worker".to_string()));
    for (key, value) in properties {
        values.insert((*key).to_string(), value.clone());
    }
    AppService {
        name: "worker".to_string(),
        properties: values,
    }
}

#[test]
fn renders_a_hardened_service_with_explicit_application_paths() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let service = service(&[
        (
            "executable",
            Value::String("Contents/MacOS/worker".to_string()),
        ),
        (
            "arguments",
            Value::Array(vec![
                Value::String("--serve".to_string()),
                Value::String("9000".to_string()),
            ]),
        ),
        ("user", Value::String("rongos-worker".to_string())),
    ]);

    let unit = ServiceUnit::render(&app, &service, &paths).unwrap();

    assert!(unit.contains("User=rongos-worker"));
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("PrivateTmp=yes"));
    assert!(unit.contains("ProtectSystem=strict"));
    assert!(unit.contains("InaccessiblePaths=/Applications /etc/rongos/apps /var/lib/rongos/apps"));
    assert!(unit.contains("/etc/rongos/secrets"));
    assert!(unit.contains("/etc/rongos/secrets"));
    assert!(unit.contains(&format!(
        "BindReadOnlyPaths={}:{}",
        paths.bundle.display(),
        paths.runtime.join("bundle").display()
    )));
    assert!(unit.contains(&format!("ReadOnlyPaths={}", paths.bundle.display())));
    let writable_paths = unit
        .lines()
        .find(|line| line.starts_with("ReadWritePaths="))
        .unwrap();
    assert!(writable_paths.contains(&paths.data.display().to_string()));
    assert!(!writable_paths.contains(&paths.bundle.display().to_string()));
    assert!(unit.contains(&paths.config.display().to_string()));
    assert!(unit.contains(&paths.cache.display().to_string()));
    assert!(unit.contains(&paths.log.display().to_string()));
    assert!(unit.contains(&paths.runtime.display().to_string()));
    assert!(unit.contains(&format!(
        "EnvironmentFile=-{}/service.env",
        paths.config.display()
    )));
    assert!(unit.contains(&format!(
        "Environment=RONGOS_LOG_DIR={}",
        paths.log.display()
    )));
    assert!(unit.contains(&format!(
        "Environment=RONGOS_RUNTIME_DIR={}",
        paths.runtime.display()
    )));
    assert!(unit.contains("ExecStart="));
    assert!(unit.contains("Contents/MacOS/worker"));
    assert!(unit.contains("--serve"));
    assert!(!unit.contains("/bin/sh -c"));
}

#[test]
fn gateway_capability_exposes_only_the_gateway_socket() {
    let app =
        manifest_with_capabilities(&[("network.gateway", CapabilityAuthorization::GatewayOnly)]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let service = service(&[]);

    let unit = ServiceUnit::render(&app, &service, &paths).unwrap();

    assert!(unit.contains("User=rongos-agent"));
    assert!(unit.contains("After=local-fs.target rongos-gateway.service"));
    assert!(unit.contains("Requires=rongos-gateway.service"));
    assert!(!unit.contains("ConditionPathExists=/run/rongos/gateway.sock"));
    assert!(unit.contains(&format!(
        "Environment=RONGOS_GATEWAY_SOCKET={}/gateway.sock",
        paths.runtime.display()
    )));
    assert!(unit.contains("RestrictAddressFamilies=AF_UNIX"));
    assert!(unit.contains("InaccessiblePaths=/run/rongos"));
    assert!(unit.contains(&format!(
        "BindReadOnlyPaths=/run/rongos/gateway.sock:{}/gateway.sock",
        paths.runtime.display()
    )));
    assert!(!unit.contains("BindReadOnlyPaths=/run/rongos/gateway.sock\n"));
    assert!(!unit.contains("/run/rongos-app/gateway.sock"));
    assert!(unit.contains(&format!("BindPaths={}", paths.data.display())));
    let writable_paths = unit
        .lines()
        .find(|line| line.starts_with("ReadWritePaths="))
        .unwrap();
    assert!(!writable_paths.contains(&paths.runtime.display().to_string()));
    assert!(!unit.contains("RONGOS_EXTERNAL_NETWORK"));
}

#[test]
fn rejects_systemd_specifiers_in_bundle_fields() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let service = service(&[(
        "arguments",
        Value::Array(vec![Value::String("%n".to_string())]),
    )]);
    assert!(ServiceUnit::render(&app, &service, &paths).is_err());
}

#[test]
fn rejects_shell_metacharacters_in_executable_and_arguments() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let service = service(&[
        (
            "executable",
            Value::String("Contents/MacOS/worker;touch".to_string()),
        ),
        (
            "arguments",
            Value::Array(vec![Value::String("$(id)".to_string())]),
        ),
    ]);

    let error = ServiceUnit::render(&app, &service, &paths).unwrap_err();
    assert!(matches!(error, AppError::InvalidField { .. }));
}

#[test]
fn rejects_root_and_shell_interpreter_groups() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let root_group = service(&[("group", Value::String("root".to_string()))]);
    assert!(ServiceUnit::render(&app, &root_group, &paths).is_err());
    let numeric_group = service(&[("group", Value::String("0".to_string()))]);
    assert!(ServiceUnit::render(&app, &numeric_group, &paths).is_err());
}

#[test]
fn rejects_root_and_shell_interpreter_services() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/srv/rongos"), &app.id).unwrap();
    let root_service = service(&[("user", Value::String("root".to_string()))]);
    assert!(ServiceUnit::render(&app, &root_service, &paths).is_err());
    let numeric_root_service = service(&[("user", Value::String("0".to_string()))]);
    assert!(ServiceUnit::render(&app, &numeric_root_service, &paths).is_err());

    let shell_service = service(&[
        ("executable", Value::String("sh".to_string())),
        (
            "arguments",
            Value::Array(vec![
                Value::String("-c".to_string()),
                Value::String("id".to_string()),
            ]),
        ),
    ]);
    assert!(ServiceUnit::render(&app, &shell_service, &paths).is_err());
}
