use crate::bundle::Bundle;
use crate::error::AppError;
use crate::manifest::{AppManifest, AppService};
use crate::paths::{AppPaths, RelativePath};
use std::fs;
use std::path::Path;

const GATEWAY_SOCKET_SOURCE: &str = "/run/rongos/gateway.sock";

#[derive(Debug, Default)]
pub struct ServiceUnit;

impl ServiceUnit {
    pub fn render_for_bundle(
        app: &AppManifest,
        service: &AppService,
        paths: &AppPaths,
        bundle_root: &Path,
    ) -> Result<String, AppError> {
        let executable = property_string(service, &["executable", "Executable"])?
            .unwrap_or_else(|| app.main_executable.clone());
        let resolved = Bundle::resolve_executable_path(bundle_root, &executable)?;
        let metadata =
            fs::symlink_metadata(&resolved).map_err(|source| AppError::io(&resolved, source))?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(AppError::InvalidField {
                field: "service.executable".to_string(),
                reason: "service executable must be a regular file inside the Bundle".to_string(),
            });
        }
        Self::render(app, service, paths)
    }

    pub fn render(
        app: &AppManifest,
        service: &AppService,
        paths: &AppPaths,
    ) -> Result<String, AppError> {
        validate_value("app.id", &app.id)?;
        validate_value("service.name", &service.name)?;
        reject_command_properties(service)?;
        let executable = property_string(service, &["executable", "Executable"])?
            .unwrap_or_else(|| app.main_executable.clone());
        validate_command_token("executable", &executable)?;
        let executable = RelativePath::parse("service.executable", &executable)?;
        if executable
            .as_path()
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_shell_interpreter)
        {
            return Err(AppError::InvalidField {
                field: "service.executable".to_string(),
                reason: "shell interpreters are not allowed".to_string(),
            });
        }
        let bundle_mount = paths.runtime.join("bundle");
        let executable_path = Bundle::declared_executable_path(
            &bundle_mount,
            &executable.as_path().to_string_lossy(),
        )?;

        let arguments = property_arguments(service)?;
        for argument in &arguments {
            validate_command_token("service.arguments", argument)?;
        }

        let user = property_string(service, &["user", "User"])?
            .unwrap_or_else(|| "rongos-agent".to_string());
        if is_root_user(&user) {
            return Err(AppError::InvalidField {
                field: "service.user".to_string(),
                reason: "application services may not run as root".to_string(),
            });
        }
        validate_value("service.user", &user)?;
        let group = property_string(service, &["group", "Group"])?;
        if let Some(group) = &group {
            if is_root_user(group) {
                return Err(AppError::InvalidField {
                    field: "service.group".to_string(),
                    reason: "application services may not run with root group".to_string(),
                });
            }
            validate_value("service.group", group)?;
        }

        let gateway_only = app
            .capabilities
            .iter()
            .any(|grant| grant.name.as_str() == "network.gateway");
        let external_network = app
            .capabilities
            .iter()
            .any(|grant| grant.name.as_str() == "network.external");
        if gateway_only && external_network {
            return Err(AppError::InvalidField {
                field: "capabilities".to_string(),
                reason: "network.gateway and network.external cannot be combined".to_string(),
            });
        }
        let writable_paths = if gateway_only {
            format!(
                "{} {} {} {}",
                paths.data.display(),
                paths.config.display(),
                paths.cache.display(),
                paths.log.display()
            )
        } else {
            format!(
                "{} {} {} {} {}",
                paths.data.display(),
                paths.config.display(),
                paths.cache.display(),
                paths.log.display(),
                paths.runtime.display()
            )
        };

        let bind_paths = if gateway_only {
            format!(
                "{} {} {} {}",
                paths.data.display(),
                paths.config.display(),
                paths.cache.display(),
                paths.log.display()
            )
        } else {
            format!(
                "{} {} {} {} {}",
                paths.data.display(),
                paths.config.display(),
                paths.cache.display(),
                paths.log.display(),
                paths.runtime.display()
            )
        };
        let mut exec_start = shell_quote(&executable_path);
        for argument in &arguments {
            exec_start.push(' ');
            exec_start.push_str(&shell_quote(Path::new(argument)));
        }

        let after = if gateway_only {
            "local-fs.target rongos-gateway.service"
        } else {
            "local-fs.target"
        };
        let mut unit = format!(
            "[Unit]\nDescription=RongOS application {} service {}\nAfter={after}\n",
            app.id, service.name
        );
        if gateway_only {
            unit.push_str("Requires=rongos-gateway.service\n");
        }
        unit.push_str("\n[Service]\nType=simple\n");
        unit.push_str(&format!("User={user}\n"));
        if let Some(group) = group {
            unit.push_str(&format!("Group={group}\n"));
        }
        unit.push_str(&format!(
            "EnvironmentFile=-{}/service.env\nEnvironment=RONGOS_LOG_DIR={}\nEnvironment=RONGOS_RUNTIME_DIR={}\nExecStart={exec_start}\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nInaccessiblePaths=/Applications /etc/rongos/apps /var/lib/rongos/apps /var/cache/rongos/apps /var/log/rongos/apps /run/rongos/apps /etc/rongos/secrets /var/lib/rongos/ledger /var/log/rongos/audit /var/lib/rongos/gateway /var/log/rongos/gateway-audit.jsonl\nBindPaths={bind_paths}\nBindReadOnlyPaths={}:{}\nReadOnlyPaths={}\nReadWritePaths={writable_paths}\n",
            paths.config.display(),
            paths.log.display(),
            paths.runtime.display(),
            paths.bundle.display(),
            bundle_mount.display(),
            bundle_mount.display(),
        ));

        if gateway_only {
            let gateway_destination = paths.runtime.join("gateway.sock");
            unit.push_str(&format!(
                "Environment=RONGOS_GATEWAY_SOCKET={}\nRestrictAddressFamilies=AF_UNIX\nInaccessiblePaths=/run/rongos\nBindReadOnlyPaths={GATEWAY_SOCKET_SOURCE}:{}\n",
                gateway_destination.display(),
                gateway_destination.display()
            ));
        } else if external_network {
            unit.push_str("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n");
        } else {
            unit.push_str("RestrictAddressFamilies=AF_UNIX\n");
        }
        unit.push_str("Restart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n");
        Ok(unit)
    }
}

fn property_string(service: &AppService, keys: &[&str]) -> Result<Option<String>, AppError> {
    for key in keys {
        if let Some(value) = service.properties.get(*key) {
            return value
                .as_string()
                .map(ToOwned::to_owned)
                .map(Some)
                .ok_or_else(|| AppError::InvalidFieldType {
                    field: format!("service.{key}"),
                    expected: "string",
                });
        }
    }
    Ok(None)
}

fn property_arguments(service: &AppService) -> Result<Vec<String>, AppError> {
    let Some(value) = service
        .properties
        .get("arguments")
        .or_else(|| service.properties.get("Arguments"))
    else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| AppError::InvalidFieldType {
            field: "service.arguments".to_string(),
            expected: "array of strings",
        })?
        .iter()
        .map(|value| {
            value
                .as_string()
                .map(ToOwned::to_owned)
                .ok_or_else(|| AppError::InvalidFieldType {
                    field: "service.arguments".to_string(),
                    expected: "array of strings",
                })
        })
        .collect()
}

fn reject_command_properties(service: &AppService) -> Result<(), AppError> {
    for key in service.properties.keys() {
        let normalized = key.to_ascii_lowercase().replace('-', "_");
        if matches!(
            normalized.as_str(),
            "command"
                | "commandline"
                | "command_line"
                | "shell"
                | "shell_hook"
                | "install_hook"
                | "preinstall"
                | "postinstall"
        ) {
            return Err(AppError::ForbiddenInstallHook {
                service: service.name.clone(),
                field: key.clone(),
            });
        }
    }
    Ok(())
}

fn validate_command_token(field: &str, value: &str) -> Result<(), AppError> {
    validate_value(field, value)?;
    if value.is_empty()
        || value.chars().any(|character| {
            matches!(
                character,
                ';' | '|'
                    | '&'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '!'
                    | '\''
                    | '"'
                    | '\\'
                    | '#'
                    | '%'
                    | '\n'
                    | '\r'
            )
        })
    {
        return Err(AppError::InvalidField {
            field: field.to_string(),
            reason: "shell metacharacters are not allowed".to_string(),
        });
    }
    Ok(())
}

fn is_shell_interpreter(name: &str) -> bool {
    matches!(name, "sh" | "bash" | "dash" | "zsh" | "fish" | "ksh")
}

fn is_root_user(value: &str) -> bool {
    value.eq_ignore_ascii_case("root") || value.trim().parse::<u64>().ok() == Some(0)
}

fn validate_value(field: &str, value: &str) -> Result<(), AppError> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_control() || character == '%')
    {
        return Err(AppError::InvalidField {
            field: field.to_string(),
            reason: "value must be non-empty and contain no control characters".to_string(),
        });
    }
    Ok(())
}

fn shell_quote(path: &Path) -> String {
    let value = path.to_string_lossy();
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "/._-=:".contains(character))
    {
        value.into_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}
