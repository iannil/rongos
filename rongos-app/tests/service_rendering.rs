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
        factory_lines: Vec::new(),
        web_resources: Vec::new(),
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
    for root in [
        "Applications",
        "etc/rongos",
        "var/lib/rongos",
        "var/cache/rongos",
        "var/log/rongos",
        "run/rongos",
    ] {
        assert!(unit.contains(&format!("TemporaryFileSystem=/srv/rongos/{root}:ro\n")));
    }
    assert!(unit.contains(&format!(
        "BindReadOnlyPaths={}:{}",
        paths.bundle.display(),
        paths.runtime.join("bundle").display()
    )));
    assert!(unit.contains(&format!(
        "ReadOnlyPaths={}",
        paths.runtime.join("bundle").display()
    )));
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
        "EnvironmentFile={}/service.env",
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
    assert!(unit.contains(&format!(
        "Environment=RONGOS_CONFIG_DIR={}\n",
        paths.config.display()
    )));
    assert!(!writable_paths.contains(&paths.config.display().to_string()));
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
    assert!(unit.contains("TemporaryFileSystem=/run/rongos:ro"));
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

#[test]
fn shared_roots_are_masked_without_inaccessible_bind_ancestors() {
    for gateway in [false, true] {
        let mut app = manifest_with_capabilities(&[]);
        if gateway {
            app = manifest_with_capabilities(&[(
                "network.gateway",
                CapabilityAuthorization::GatewayOnly,
            )]);
        }
        let paths = AppPaths::for_id(Path::new("/"), &app.id).unwrap();
        let unit = ServiceUnit::render(&app, &service(&[]), &paths).unwrap();
        let values = |key: &str| {
            unit.lines()
                .filter_map(|line| line.strip_prefix(key))
                .flat_map(str::split_whitespace)
                .collect::<Vec<_>>()
        };
        let hidden = values("InaccessiblePaths=");
        let overlays = values("TemporaryFileSystem=");
        for parent in [
            "/Applications",
            "/etc/rongos/apps",
            "/var/lib/rongos/apps",
            "/var/cache/rongos/apps",
            "/var/log/rongos/apps",
            "/run/rongos/apps",
            "/etc/rongos/secrets",
            "/var/lib/rongos/gateway",
            "/var/log/rongos/gateway-audit.jsonl",
        ] {
            assert!(
                overlays.iter().any(|mount| mount
                    .strip_suffix(":ro")
                    .is_some_and(|root| Path::new(parent).starts_with(root))),
                "unmasked {parent}"
            );
        }
        for bind in values("BindPaths=")
            .into_iter()
            .chain(values("BindReadOnlyPaths="))
        {
            for component in bind.split(':') {
                assert!(
                    !hidden
                        .iter()
                        .any(|root| Path::new(component).starts_with(root.trim_start_matches('-'))),
                    "inaccessible {component}"
                );
            }
        }
        let writable = values("BindPaths=");
        for own in [&paths.log, &paths.data, &paths.cache] {
            assert!(writable.contains(&own.to_str().unwrap()));
        }
        assert_eq!(
            writable.contains(&paths.runtime.to_str().unwrap()),
            !gateway
        );
        let config = paths.config.to_str().unwrap();
        assert_eq!(values("Environment=RONGOS_CONFIG_DIR="), [config]);
        assert!(!writable.contains(&config));
        assert!(!values("ReadWritePaths=").contains(&config));
        assert!(values("BindReadOnlyPaths=").contains(&config));
        assert!(unit.contains(&format!(
            "ExecStart={}/bundle/Contents/MacOS/app",
            paths.runtime.display()
        )));
    }
}

#[test]
fn service_cannot_request_extra_group_memberships() {
    let app = manifest_with_capabilities(&[]);
    let paths = AppPaths::for_id(Path::new("/"), &app.id).unwrap();
    for key in ["SupplementaryGroups", "supplementary_groups"] {
        let worker = service(&[(key, Value::String("wheel".into()))]);
        assert!(ServiceUnit::render(&app, &worker, &paths).is_err());
    }
    let unit = ServiceUnit::render(&app, &service(&[]), &paths).unwrap();
    assert!(unit.lines().any(|line| line == "SupplementaryGroups="));
}
