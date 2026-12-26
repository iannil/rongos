//! Real factoryctl with a private UDS serving ABI frames and an isolated model command.
use abi::{GatewayRequest, GatewayResponse};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const ROUTE: &[&str] = &["route", "local-only"];
const READS: &[&[&str]] = &[ROUTE, &["status"], &["route-status"]];
const SECRET: &str = "sk-private-fixture";

struct Sandbox(PathBuf);

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn ctl(args: &[&str], reply: Option<Value>, exit: i32) -> Value {
    ctl_with_status(
        args,
        reply,
        exit,
        "rongos-model: upstream=http://127.0.0.1:9/private provider=openai key=present",
    )
}

fn ctl_with_status(args: &[&str], reply: Option<Value>, exit: i32, lines: &str) -> Value {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = PathBuf::from(format!(
        "/tmp/f08-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Sandbox(path);
    let sock = dir.0.join("gateway.sock");
    let writer = dir.0.join("rongos-model");
    fs::write(
        &writer,
        r#"#!/bin/sh
case "$*" in
  'route local-only') exit "$WRITER_EXIT" ;;
  status) printf '%s\n' "$STATUS_LINES" ;;
  list) exit 0 ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&writer, fs::Permissions::from_mode(0o700)).unwrap();
    let server = reply.map(|frame| {
        let listener = UnixListener::bind(&sock).unwrap();
        std::thread::spawn(move || {
            // A regression skipping the gateway request must fail instead of hanging join().
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(std::time::Instant::now() < deadline, "missing route query");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            assert!(matches!(
                abi::read_msg(&mut stream).unwrap(),
                GatewayRequest::RouteStatus
            ));
            abi::write_msg(&mut stream, &frame).unwrap();
        })
    });
    let out = Command::new(env!("CARGO_BIN_EXE_factoryctl"))
        .env_clear()
        .env("RONGOS_GATEWAY_SOCK", &sock)
        .env("RONGOS_MODEL_BIN", &writer)
        .env("RONGOS_MODEL_CANDIDATES_FILE", dir.0.join("candidates"))
        .env("WRITER_EXIT", exit.to_string())
        .env("STATUS_LINES", lines)
        .args(["--jsonl", "model"])
        .args(args)
        .output()
        .unwrap();
    if let Some(server) = server {
        server.join().unwrap();
    }
    for bytes in [&out.stdout, &out.stderr] {
        let text = String::from_utf8_lossy(bytes);
        assert!(!text.contains(SECRET) && !text.contains("127.0.0.1:9"));
    }
    assert_eq!(out.status.success(), matches!(exit, 0 | 5));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    if args == ROUTE {
        assert_eq!(v["exit_code"], exit);
        assert_eq!(v["ok"], matches!(exit, 0 | 5));
        assert_eq!(v["route"], "local-only");
    }
    v
}

fn status(route: &str) -> Value {
    serde_json::to_value(GatewayResponse::RouteStatus {
        route: route.into(),
        provider: "openai".into(),
        model: "fixture".into(),
        remote_configured: true,
        api_key_present: true,
        local_configured: true,
        embedding_configured: false,
        model_aliased: false,
    })
    .unwrap()
}

#[test]
fn reload_requires_a_saved_route_and_matching_live_snapshot() {
    for (exit, route, reloaded) in [
        (0, "local-only", true),
        (5, "local-only", true),
        (0, "remote-only", false),
        (5, "remote-only", false),
        (1, "local-only", false),
    ] {
        let v = ctl(ROUTE, Some(status(route)), exit);
        assert_eq!(v["live_available"], true);
        assert_eq!(v["reloaded"], reloaded, "{exit} {route}");
        assert_eq!(v["live"]["route"], route);
    }
}

#[test]
fn all_reads_expose_the_same_snapshot_and_keep_the_legacy_tag() {
    let frame = status("local-only");
    for args in READS {
        let v = ctl(args, Some(frame.clone()), 0);
        let live = &v[if args[0] == "route-status" {
            "route_status"
        } else {
            "live"
        }];
        assert_eq!(v["live_available"], true);
        assert_eq!(live["RouteStatus"], frame["RouteStatus"]);
        assert_eq!(live["route"], "local-only");
        assert_eq!(live["api_key_present"], true);
        if args[0] == "status" {
            assert_eq!(v["available"], true);
            assert!(v["status_lines"][0]
                .as_str()
                .unwrap()
                .contains("key=present"));
        }
    }
}

#[test]
fn offline_status_never_echoes_untrusted_provider_or_key_fields() {
    for upstream in ["http://127.0.0.1:9/private", "none"] {
        let lines = format!(
            "rongos-model: route=local-only fallback=none\n\
             rongos-model: upstream={upstream} provider={SECRET} key=missing"
        );
        let v = ctl_with_status(&["status"], None, 0, &lines);
        assert_eq!(v["available"], true);
        assert_eq!(v["live_error"], "unreachable");
        assert_eq!(
            v["status_lines"][0],
            "rongos-model: route=local-only fallback=none"
        );
        assert!(v["status_lines"][1]
            .as_str()
            .unwrap()
            .ends_with("key=missing"));
    }
    let lines = format!("rongos-model: upstream=none provider=unknown key={SECRET}");
    let v = ctl_with_status(&["status"], None, 0, &lines);
    assert!(!v["status_lines"][0].as_str().unwrap().contains("unknown"));
}

#[test]
fn offline_status_omits_invalid_route_value_but_retains_fallback_and_provider() {
    let lines = format!(
        "rongos-model: RONGOS_LLM_ROUTE={SECRET} 不是合法路由,按未设置处理\n\
         rongos-model: route=remote-only fallback=none\n\
         rongos-model: upstream=none provider=anthropic key=present"
    );
    let v = ctl_with_status(&["status"], None, 0, &lines);
    assert_eq!(v["live_available"], false);
    assert_eq!(v["live_error"], "unreachable");
    assert!(v["status_lines"][0]
        .as_str()
        .unwrap()
        .contains("RONGOS_LLM_ROUTE"));
    assert_eq!(
        v["status_lines"][1],
        "rongos-model: route=remote-only fallback=none"
    );
    assert_eq!(
        v["status_lines"][2],
        "rongos-model: upstream=none provider=anthropic key=present"
    );
}

fn assert_unavailable(frame: Option<Value>, reason: &str) {
    for args in READS {
        let v = ctl(args, frame.clone(), 0);
        assert_eq!(v["live_available"], false);
        assert_eq!(v["live_error"], reason);
        assert!(v["live"].is_null() && v["route_status"].is_null());
        match args[0] {
            "route" => assert_eq!(v["reloaded"], false),
            "route-status" => assert_eq!(v["error"], reason),
            "status" => assert_eq!(v["available"], true),
            _ => unreachable!(),
        }
    }
}

#[test]
fn gateway_denial_is_never_a_live_snapshot() {
    let denied = GatewayResponse::Err {
        code: abi::EPERM,
        message: SECRET.into(),
    };
    assert_unavailable(Some(serde_json::to_value(denied).unwrap()), "rejected");
}

#[test]
fn missing_socket_is_distinct_from_denial() {
    assert_unavailable(None, "unreachable");
}

#[test]
fn credentials_and_urls_in_snapshot_labels_are_not_echoed() {
    for (field, value) in [
        ("model", SECRET),
        ("provider", "http://127.0.0.1:9/private"),
    ] {
        let mut frame = status("local-only");
        frame["RouteStatus"][field] = json!(value);
        assert_unavailable(Some(frame), "invalid_response");
    }
}

#[test]
fn unrelated_and_malformed_frames_are_not_echoed() {
    for frame in [
        json!({"LlmChunk": {"text_delta": SECRET}}),
        json!({(SECRET): {}}),
        status(SECRET),
    ] {
        assert_unavailable(Some(frame), "invalid_response");
    }
}
