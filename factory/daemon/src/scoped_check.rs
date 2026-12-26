//! One-shot diagnostic. Never starts a listener or loads application state.
use serde_json::{json, Value};
use std::ffi::OsString;

#[cfg(target_os = "linux")]
fn probe(args: &[OsString]) -> Result<Value, &'static str> {
    use agentd::scoped::{
        transport::client::{ReadClient, ReadQuery},
        wire::{Response, TaskRef},
    };
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    let invalid = "invalid_arguments";
    let (dir, action, query) = match args {
        [dir] => (dir, "list", ReadQuery::List),
        [dir, op, aid, instance] => {
            let task = TaskRef {
                aid: aid.to_str().and_then(|s| s.parse().ok()).ok_or(invalid)?,
                instance_id: instance.to_str().ok_or(invalid)?.into(),
            };
            if !task.valid() {
                return Err(invalid);
            }
            match op.to_str() {
                Some("info") => (dir, "info", ReadQuery::Info(task)),
                Some("logs") => (dir, "logs", ReadQuery::Logs(task, 1)),
                _ => return Err(invalid),
            }
        }
        _ => return Err(invalid),
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let client = ReadClient::open(dir.as_ref(), "org.rongos.factory", deadline)
        .map_err(|_| "endpoint_unavailable")?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "clock")?
        .as_nanos();
    let id = format!("factory-{action}-{nonce:x}");
    let mut report = json!({"action":action, "request_id":id, "query":"ok"});
    match client.query(&id, query) {
        Ok(Response::List { tasks, .. }) => report["tasks"] = json!(tasks.len()),
        Ok(Response::Info { state, .. }) => report["state"] = json!(state),
        Ok(Response::Logs { truncated, .. }) => report["truncated"] = json!(truncated),
        other => {
            report["query"] = json!("failed");
            report["reason"] = json!(match other {
                Ok(Response::Error {
                    code: abi::EPERM, ..
                }) => "denied",
                Ok(Response::Error {
                    code: abi::EAGAIN, ..
                }) => "unavailable",
                Ok(Response::Error { code: abi::EIO, .. }) => "io_failure",
                _ => "query_failed",
            });
        }
    }
    Ok(report)
}

#[cfg(not(target_os = "linux"))]
fn probe(_: &[OsString]) -> Result<Value, &'static str> {
    Err("unsupported")
}

pub fn run(args: &[OsString]) -> ! {
    let result = match args {
        [flag, rest @ ..] if flag == "--check-scoped-runtime" => probe(rest),
        _ => Err("invalid_arguments"),
    };
    let mut report = result.unwrap_or_else(|reason| {
        json!({
            "query": "failed", "reason": reason,
            "usage": "factoryd --check-scoped-runtime SOCKET_DIR [info|logs AID INSTANCE_ID]",
        })
    });
    report["activation"] = json!("blocked");
    println!("{report}");
    std::process::exit(i32::from(report["query"] != "ok"));
}
