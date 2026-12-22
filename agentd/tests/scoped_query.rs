use agentd::scoped::{
    identity::{Grant, GrantRecord, Policy, ProcessIdentity},
    owned::{OwnedTable, OwnedTask, MAX_TASKS_PER_PRINCIPAL},
    query::{project, Projection},
    wire::{self, Limits, Request, Response, TaskRef, TaskState, TaskSummary},
};
use std::fs::{File, OpenOptions};
use std::io::{Seek, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

const NOW: u64 = 90;
const UID: u32 = 1001;
fn limits() -> Limits {
    Limits {
        cpu_ms: 50,
        mem_bytes: 67108864,
        pids_max: 1,
        wall_ms: 1000,
    }
}
fn record() -> GrantRecord {
    GrantRecord {
        principal: "a".into(),
        uid: UID,
        epoch: 7,
        expires_ms: 100,
        scope: "area-1".into(),
        service_instance: ProcessIdentity {
            boot_id: "b".into(),
            pid: 23,
            start_ticks: 9,
            unit_instance: "u".into(),
            cgroup: "/a".into(),
        },
        actions: ["list", "info", "logs", "spawn"].map(String::from).into(),
        template_ids: vec!["probe".into()],
        limits: limits(),
    }
}
fn policy() -> Policy {
    Policy::new(10, 20, &[30], &["probe"]).unwrap()
}
fn checked(r: GrantRecord) -> Grant {
    policy()
        .validate_current(&[r], Some(NOW))
        .unwrap()
        .remove(0)
}
fn only(action: &str) -> Grant {
    checked(GrantRecord {
        actions: vec![action.into()],
        ..record()
    })
}
fn unchecked() -> Grant {
    serde_json::from_value(serde_json::json!(record())).unwrap()
}
fn target(aid: u32, id: &str) -> TaskRef {
    TaskRef {
        aid,
        instance_id: id.into(),
    }
}
fn task(g: &Grant, aid: u32, id: &str, log: Option<File>) -> OwnedTask {
    OwnedTask::new(
        g,
        target(aid, id),
        TaskState::Running,
        "probe".into(),
        limits(),
        log,
        NOW,
    )
    .unwrap()
}
fn list() -> Request {
    Request::List {
        version: 1,
        request_id: "r".into(),
    }
}
fn info(aid: u32, id: &str) -> Request {
    Request::Info {
        version: 1,
        request_id: "r".into(),
        aid,
        instance_id: id.into(),
    }
}
fn logs_for(aid: u32, id: &str, lines: u32) -> Request {
    Request::Logs {
        version: 1,
        request_id: "r".into(),
        aid,
        instance_id: id.into(),
        tail_lines: lines,
    }
}
fn logs(lines: u32) -> Request {
    logs_for(7, "i7", lines)
}
fn run(t: &OwnedTable, r: Request, g: &Grant, uid: u32, now: u64) -> Projection {
    let req = wire::decode_request(&wire::encode_request(&r).unwrap()).unwrap();
    project(t, &req, g, uid, now).unwrap()
}
fn success(t: &OwnedTable, r: Request, g: &Grant) -> Response {
    let Projection::Candidate(packet) = run(t, r, g, g.uid, NOW) else {
        panic!("expected read candidate")
    };
    assert!(packet.len() <= 65536);
    wire::decode_response(&packet).unwrap()
}
fn error(code: u16) -> Vec<u8> {
    wire::encode_response(&Response::Error {
        version: 1,
        request_id: "r".into(),
        code,
    })
    .unwrap()
}
fn denied(value: Projection) {
    let Projection::Denied(packet) = value else {
        panic!("expected denial")
    };
    assert_eq!(packet, error(abi::EPERM));
}

#[test]
fn list_filters_before_returning_ordered_references_and_info_has_only_v1_fields() {
    let mut other = GrantRecord {
        principal: "b".into(),
        uid: 1002,
        epoch: 8,
        ..record()
    };
    other.service_instance.pid += 1;
    let mut owner = record();
    owner.template_ids.push("batch".into());
    owner.limits.pids_max = 3;
    let grants = Policy::new(10, 20, &[30], &["probe", "batch"])
        .unwrap()
        .validate_current(&[owner, other], Some(NOW))
        .unwrap();
    let (a, b) = (&grants[0], &grants[1]);
    let mut t = OwnedTable::default();
    let batch_limits = Limits {
        cpu_ms: 25,
        mem_bytes: 33554432,
        pids_max: 2,
        wall_ms: 500,
    };
    t.insert(
        OwnedTask::new(
            a,
            target(9, "i9"),
            TaskState::Exited,
            "batch".into(),
            batch_limits.clone(),
            Some(file(a.principal.as_bytes(), true)),
            NOW,
        )
        .unwrap(),
    )
    .unwrap();
    for (g, n) in [(b, 8), (a, 7)] {
        let log = file(g.principal.as_bytes(), true);
        t.insert(task(g, n, &format!("i{n}"), Some(log))).unwrap();
    }
    for (g, rows) in [
        (
            &only("list"),
            vec![(7, TaskState::Running), (9, TaskState::Exited)],
        ),
        (b, vec![(8, TaskState::Running)]),
    ] {
        assert_eq!(
            success(&t, list(), g),
            Response::List {
                version: 1,
                request_id: "r".into(),
                tasks: rows
                    .into_iter()
                    .map(|(n, state)| TaskSummary {
                        task: target(n, &format!("i{n}")),
                        state
                    })
                    .collect()
            }
        );
    }
    assert_eq!(
        success(&t, info(7, "i7"), &only("info")),
        Response::Info {
            version: 1,
            request_id: "r".into(),
            task: target(7, "i7"),
            state: TaskState::Running,
            template_id: "probe".into(),
            limits: limits()
        }
    );
    assert_eq!(
        success(&t, info(9, "i9"), &only("info")),
        Response::Info {
            version: 1,
            request_id: "r".into(),
            task: target(9, "i9"),
            state: TaskState::Exited,
            template_id: "batch".into(),
            limits: batch_limits
        }
    );
    denied(run(&t, info(8, "i8"), a, UID, NOW));
    for (reader, request, expected, stranger) in
        [(a, logs(1), "a", b), (b, logs_for(8, "i8", 1), "b", a)]
    {
        let Response::Logs { text, .. } = success(&t, request.clone(), reader) else {
            panic!()
        };
        assert_eq!(text, expected);
        denied(run(&t, request, stranger, stranger.uid, NOW));
    }
}

#[test]
fn denials_are_byte_identical_including_empty_table_and_missing_log() {
    let g = checked(record());
    let mut t = OwnedTable::default();
    for (grant, uid, now) in [
        (&g, 0, NOW),
        (&g, 2000, NOW),
        (&g, UID, 100),
        (&g, UID, NOW - 1),
        (&unchecked(), UID, NOW),
        (&only("info"), UID, NOW),
        (&only("spawn"), UID, NOW),
    ] {
        denied(run(&t, list(), grant, uid, now));
    }
    t.insert(task(&g, 7, "i7", None)).unwrap();
    for changed in [
        GrantRecord {
            epoch: 8,
            ..record()
        },
        GrantRecord {
            scope: "other".into(),
            ..record()
        },
        GrantRecord {
            principal: "b".into(),
            ..record()
        },
        GrantRecord {
            uid: 1002,
            ..record()
        },
    ] {
        let other = checked(changed);
        assert_eq!(
            success(&t, list(), &other),
            Response::List {
                version: 1,
                request_id: "r".into(),
                tasks: vec![]
            }
        );
        for r in [info(7, "i7"), logs(1)] {
            denied(run(&t, r, &other, other.uid, NOW));
        }
    }
    for r in [info(7, "i7"), logs(1)] {
        for (grant, uid, now) in [
            (&g, UID, 100),
            (&g, 2000, NOW),
            (&only("list"), UID, NOW),
            (&unchecked(), UID, NOW),
        ] {
            denied(run(&t, r.clone(), grant, uid, now));
        }
    }
    for r in [
        info(7, "old"),
        info(8, "i7"),
        logs_for(7, "old", 1),
        logs_for(8, "i7", 1),
        Request::Spawn {
            version: 1,
            request_id: "r".into(),
            template_id: "probe".into(),
            workspace_id: "w".into(),
            run_ms: 1,
            limits: None,
        },
    ] {
        denied(run(&t, r, &g, UID, NOW));
    }
    denied(run(&t, logs(1), &only("info"), UID, NOW));
    denied(run(&t, info(7, "i7"), &only("logs"), UID, NOW));
    assert!(policy()
        .validate_current(
            &[GrantRecord {
                actions: vec![],
                ..record()
            }],
            Some(NOW)
        )
        .is_err());
}

fn file(bytes: &[u8], read: bool) -> File {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "scoped-query-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut f = OpenOptions::new()
        .create_new(true)
        .read(read)
        .write(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    f.write_all(bytes).unwrap();
    f
}

#[test]
fn invalid_bindings_and_duplicate_identifiers_or_logs_cannot_replace_a_task() {
    let g = checked(record());
    for (grant, reference, template, quota, now) in [
        (&unchecked(), target(7, "i7"), "probe", limits(), NOW),
        (&g, target(7, "i7"), "probe", limits(), 100),
        (&g, target(0, "i7"), "probe", limits(), NOW),
        (&g, target(7, ""), "probe", limits(), NOW),
        (&g, target(7, "../bad"), "probe", limits(), NOW),
        (&g, target(7, "i7"), "", limits(), NOW),
        (
            &g,
            target(7, "i7"),
            "probe",
            Limits {
                wall_ms: 0,
                ..limits()
            },
            NOW,
        ),
    ] {
        assert!(OwnedTask::new(
            grant,
            reference,
            TaskState::Exited,
            template.into(),
            quota,
            None,
            now
        )
        .is_err());
    }
    let mut t = OwnedTable::default();
    let f = file(b"ok", true);
    t.insert(task(&g, 7, "i7", Some(f.try_clone().unwrap())))
        .unwrap();
    for bad in [
        task(&g, 7, "old", None),
        task(&g, 8, "i7", None),
        task(&g, 8, "i8", Some(f)),
    ] {
        assert!(t.insert(bad).is_err());
    }
    assert_eq!(
        success(&t, logs(1), &g),
        Response::Logs {
            version: 1,
            request_id: "r".into(),
            text: "ok".into(),
            truncated: false
        }
    );
}

#[test]
fn worst_case_list_fits_in_one_packet_or_insertion_fails() {
    let g = checked(record());
    let mut t = OwnedTable::default();
    for n in 0..MAX_TASKS_PER_PRINCIPAL {
        t.insert(task(&g, u32::MAX - n as u32, &format!("{n:064}"), None))
            .unwrap();
    }
    assert!(t.insert(task(&g, 7, "extra", None)).is_err());
    let b = checked(GrantRecord {
        principal: "b".into(),
        uid: 1002,
        epoch: 8,
        ..record()
    });
    t.insert(task(&b, 7, "extra", None)).unwrap();
    let Response::List { tasks, .. } = success(
        &t,
        Request::List {
            version: 1,
            request_id: "r".repeat(64),
        },
        &g,
    ) else {
        panic!()
    };
    assert!(!tasks.is_empty());
    assert_eq!(tasks.len(), MAX_TASKS_PER_PRINCIPAL);
}

#[test]
fn absent_or_unreadable_log_is_io_error_only_after_authorization() {
    let g = checked(record());
    for log in [None, Some(file(b"bad", false)), Some(file(b"", false))] {
        let mut t = OwnedTable::default();
        t.insert(task(&g, 7, "i7", log)).unwrap();
        denied(run(&t, logs(1), &only("list"), UID, NOW));
        let Projection::IoError(packet) = run(&t, logs(1), &g, UID, NOW) else {
            panic!("expected EIO")
        };
        assert_eq!(packet, error(abi::EIO));
    }
}
fn tail(bytes: &[u8], lines: u32) -> (String, bool) {
    let g = only("logs");
    let mut t = OwnedTable::default();
    let mut f = file(bytes, true);
    f.rewind().unwrap();
    t.insert(task(&g, 7, "i7", Some(f.try_clone().unwrap())))
        .unwrap();
    let r = Request::Logs {
        version: 1,
        request_id: "r".repeat(64),
        aid: 7,
        instance_id: "i7".into(),
        tail_lines: lines,
    };
    let Response::Logs {
        text, truncated, ..
    } = success(&t, r, &g)
    else {
        panic!()
    };
    assert_eq!(f.stream_position().unwrap(), 0);
    (text, truncated)
}
#[test]
fn log_tail_counts_requested_lines_without_flagging_unrequested_history() {
    for (bytes, n, want) in [
        (b"".as_slice(), 1, ""),
        (b"a\nb\n", 1, "b\n"),
        (b"a\nb", 1, "b"),
        (b"a\n\n", 1, "\n"),
        (b"a\n\xff\nb", 2, "\u{fffd}\nb"),
        (b"a\nb\n", 4096, "a\nb\n"),
    ] {
        assert_eq!(tail(bytes, n), (want.into(), false));
    }
    assert_eq!(
        tail(format!("{}\nlast\n", "a".repeat(90000)).as_bytes(), 1),
        ("last\n".into(), false)
    );
    let newest = format!("first-kept\n{}newest\n", "x\n".repeat(4094));
    assert_eq!(
        tail(format!("oldest\n{newest}").as_bytes(), 4096),
        (newest, false)
    );
    for n in [0, 4097] {
        assert!(wire::encode_request(&logs(n)).is_err());
        assert!(project(
            &OwnedTable::default(),
            &logs(n),
            &checked(record()),
            UID,
            NOW
        )
        .is_err());
    }
}

#[test]
fn truncation_flag_requires_actual_loss_even_when_true_saves_one_byte() {
    // 64 字节请求号下，含前缀的空日志响应占 141 字节（truncated=false）。
    let full = "x".repeat(65536 - 141);
    assert_eq!(tail(full.as_bytes(), 1), (full.clone(), false));
    assert_eq!(tail(format!("y{full}").as_bytes(), 1), (full, true));
}

#[test]
fn logs_keep_the_longest_fitting_suffix_after_json_escaping() {
    for unit in ["x", "中", "\0", "\"", "\\", "\t"] {
        let input = format!("{}end", unit.repeat(90000));
        let (text, truncated) = tail(input.as_bytes(), 1);
        assert!(truncated && input.ends_with(&text) && text.ends_with("end"));
        let larger = Response::Logs {
            version: 1,
            request_id: "r".repeat(64),
            text: format!("{unit}{text}"),
            truncated: true,
        };
        assert_eq!(wire::encode_response(&larger), Err(wire::WireError::Length));
    }
}
