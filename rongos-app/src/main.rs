use rongos_app::bundle::Bundle;
use rongos_app::error::AppError;
use rongos_app::lifecycle::Lifecycle;
use serde::Serialize;
use std::env;
use std::path::PathBuf;

#[derive(Debug, Serialize)]
struct Event<'a> {
    app_id: &'a str,
    version: &'a str,
    operation: &'a str,
    status: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
}

fn main() {
    let code = run(env::args().skip(1).collect());
    std::process::exit(code);
}

fn run(args: Vec<String>) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_help();
        return 0;
    }
    let mut jsonl = false;
    let mut root = PathBuf::from(env::var_os("RONGOS_APP_ROOT").unwrap_or_else(|| "/".into()));
    let mut positional = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--jsonl" => jsonl = true,
            "--root" => {
                index += 1;
                if index >= args.len() {
                    return usage_error(jsonl, "--root requires a path");
                }
                root = PathBuf::from(&args[index]);
            }
            value if value.starts_with('-') => return usage_error(jsonl, "unknown option"),
            value => positional.push(value.to_string()),
        }
        index += 1;
    }
    if positional.is_empty() {
        return usage_error(jsonl, "a command is required");
    }
    let command = positional[0].as_str();
    let expected_args = match command {
        "list" => 0,
        "register" | "verify" | "install" | "enable" | "disable" | "launch" | "stop" | "remove"
        | "upgrade" | "rollback" | "info" | "doctor" => 1,
        _ => return usage_error(jsonl, "unknown command"),
    };
    if positional.len() != expected_args + 1 {
        return usage_error(jsonl, "the command requires exactly one argument");
    }
    let argument = positional.get(1).map(String::as_str).unwrap_or("");
    let lifecycle = Lifecycle::new(&root);
    if command == "list" {
        return match lifecycle.list() {
            Ok(records) => {
                for record in records {
                    emit(jsonl, &record.app_id, &record.version, "list", "ok", None);
                }
                0
            }
            Err(error) => {
                emit(jsonl, "", "", "list", "error", Some(error_code(&error)));
                1
            }
        };
    }
    let known_context = match command {
        "register" | "upgrade" => Bundle::open(&PathBuf::from(argument)).ok().map(|bundle| {
            (
                bundle.manifest().id.clone(),
                bundle.manifest().version.clone(),
            )
        }),
        _ => lifecycle
            .record(argument)
            .ok()
            .map(|record| (record.app_id, record.version)),
    };
    let result = match command {
        "register" => lifecycle
            .register(&PathBuf::from(argument))
            .map(|record| (record.app_id, record.version)),
        "verify" => lifecycle
            .verify(argument)
            .map(|bundle| (bundle.manifest.id, bundle.manifest.version)),
        "install" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .install(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "enable" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .enable(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "disable" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .disable(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "launch" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .launch(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "stop" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .stop(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "remove" => lifecycle.record(argument).and_then(|record| {
            lifecycle
                .remove(argument)
                .map(|_| (record.app_id, record.version))
        }),
        "upgrade" => lifecycle
            .upgrade(&PathBuf::from(argument))
            .map(|result| (result.app_id, result.version)),
        "rollback" => lifecycle.record(argument).and_then(|_| {
            lifecycle
                .rollback(argument)
                .map(|result| (result.app_id, result.version))
        }),
        "info" => lifecycle
            .record(argument)
            .map(|record| (record.app_id, record.version)),
        "doctor" => lifecycle
            .verify(argument)
            .map(|bundle| (bundle.manifest.id, bundle.manifest.version)),
        _ => unreachable!(),
    };
    match result {
        Ok((app_id, version)) => {
            emit(jsonl, &app_id, &version, command, "ok", None);
            0
        }
        Err(error) => {
            let (app_id, version) = known_context
                .map(|(app_id, version)| (app_id, version))
                .unwrap_or_else(|| (argument.to_string(), String::new()));
            emit(
                jsonl,
                &app_id,
                &version,
                command,
                "error",
                Some(error_code(&error)),
            );
            if !jsonl {
                eprintln!("{error}");
            }
            1
        }
    }
}

fn emit(
    jsonl: bool,
    app_id: &str,
    version: &str,
    operation: &str,
    status: &str,
    error_code: Option<&str>,
) {
    let event = Event {
        app_id,
        version,
        operation,
        status,
        error_code,
    };
    if jsonl {
        println!(
            "{}",
            serde_json::to_string(&event).expect("event serialization cannot fail")
        );
    } else if status == "ok" {
        println!("{operation} {app_id} {version} ok");
    }
}

fn usage_error(jsonl: bool, message: &str) -> i32 {
    if jsonl {
        emit(true, "", "", "parse", "error", Some("usage"));
    } else {
        eprintln!("error: {message}");
        eprintln!("try `rongos-app --help`");
    }
    2
}

fn error_code(error: &AppError) -> &'static str {
    match error {
        AppError::UnknownApp { .. } => "unknown_app",
        AppError::NotInstalled { .. } => "not_installed",
        AppError::NotEnabled { .. } => "not_enabled",
        AppError::HealthCheckFailed { .. } => "health_check_failed",
        AppError::NoRollbackVersion { .. } => "no_rollback_version",
        AppError::SupervisorUnavailable { .. } => "supervisor_unavailable",
        AppError::UnsupportedHealthCheck { .. } => "unsupported_health_check",
        AppError::InvalidSignature => "invalid_signature",
        AppError::CapabilityApprovalRequired { .. } => "capability_approval_required",
        AppError::Duplicate { .. } => "duplicate",
        AppError::UnsupportedHostArchitecture { .. } => "unsupported_host_architecture",
        AppError::RegistryParse { .. } => "registry_parse",
        AppError::RegistrySerialize { .. } => "registry_serialize",
        AppError::Io { .. } => "io",
        _ => "validation",
    }
}

fn print_help() {
    println!("rongos-app - manage RongOS application Bundles");
    println!();
    println!("Usage: rongos-app [--root PATH] [--jsonl] <command> <argument>");
    println!();
    println!("Commands:");
    for command in [
        "list", "info", "register", "verify", "install", "enable", "disable", "launch", "stop",
        "remove", "upgrade", "rollback", "doctor",
    ] {
        println!("  {command:<10} Bundle path or App ID");
    }
    println!();
    println!("Options:");
    println!("  --root PATH  use an alternate RongOS application root");
    println!("  --jsonl      emit one JSON object per lifecycle transition");
    println!("  -h, --help   show this help");
}
