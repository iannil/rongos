use super::*;
use crate::{
    scoped::identity::{GrantRecord, Policy, ProcessIdentity},
    table::Table,
};

fn logs() -> [File; 2] {
    ["Cargo.toml", "src/lib.rs"].map(|name| {
        File::open(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).unwrap()
    })
}

fn id(log: &File) -> (u64, u64) {
    let m = log.metadata().unwrap();
    (m.dev(), m.ino())
}

fn grant() -> Grant {
    let record = GrantRecord {
        principal: "a".into(),
        uid: 1001,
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
        limits: Limits {
            cpu_ms: 50,
            mem_bytes: 67108864,
            pids_max: 1,
            wall_ms: 1000,
        },
    };
    Policy::new(10, 20, &[30], &["probe"])
        .unwrap()
        .validate_current(&[record], Some(90))
        .unwrap()
        .remove(0)
}

fn row(task: &TaskRef, log: Option<&File>) -> OwnedTask {
    row_with_state(task, log, TaskState::Running)
}

fn row_with_state(task: &TaskRef, log: Option<&File>, state: TaskState) -> OwnedTask {
    let grant = grant();
    OwnedTask::new(
        &grant,
        task.clone(),
        state,
        "probe".into(),
        grant.limits.clone(),
        log.map(|f| f.try_clone().unwrap()),
        90,
    )
    .unwrap()
}

#[test]
fn ordinary_registration_cannot_claim_a_probe_reservation() {
    let mut t = Table::new();
    let [log, other] = logs();
    let task = t.reserve_probe("first", id(&log)).unwrap();
    assert_eq!(t.register_scoped(row(&task, None)), Err(abi::EINVAL));
    assert_eq!(
        t.register_scoped(row(&task, Some(&other))),
        Err(abi::EINVAL)
    );
    assert!(t.ordinary_log(99, id(&other)));
    assert!(!t.ordinary_log(99, id(&log)));
    assert!(t.scoped_view().read().unwrap().rows().next().is_none());
}

fn check(t: &Table, task: &TaskRef, log: &File, state: TaskState) {
    use std::os::unix::fs::FileExt;
    let view = t.scoped_view();
    let table = view.read().unwrap();
    let got = table.lookup(task.aid, &task.instance_id).unwrap();
    assert_eq!(got.state(), state);
    let file = got.log.as_ref().unwrap();
    assert_eq!(id(file), id(log));
    assert_eq!(file.read_at(&mut [0], 0).unwrap(), 1);
    assert!(t.snapshot().is_empty() && t.runtime_snapshot().entries.is_empty());
    assert!(!t.ordinary_log(99, id(log)));
}

#[test]
fn restored_publication_requires_protection_and_the_original_readable_log() {
    let mut t = Table::new();
    let [log, other] = logs();
    let task = TaskRef {
        aid: 17,
        instance_id: "original".into(),
    };
    let attempt = || row(&task, Some(&log));
    assert!(t.publish_restored(attempt()).is_err());
    t.protect_scoped(&task, id(&log), Some(301)).unwrap();
    let view = t.scoped_view();
    assert!(view.read().unwrap().rows().next().is_none());
    assert!(t.register_scoped(attempt()).is_err());
    assert!(t.publish_probe(attempt(), 301).is_err());
    let wrong = TaskRef {
        instance_id: "replacement".into(),
        ..task.clone()
    };
    assert!(t.publish_restored(row(&wrong, Some(&log))).is_err());
    assert!(t.publish_restored(row(&task, None)).is_err());
    assert!(t.publish_restored(row(&task, Some(&other))).is_err());
    let held = view.read().unwrap();
    assert!(held.rows().next().is_none());
    assert_eq!(t.publish_restored(attempt()), Err(abi::EAGAIN));
    drop(held);
    t.publish_restored(attempt()).unwrap();
    assert!(t.publish_restored(attempt()).is_err());
    assert!(!t.record_scoped_exit(301, 0));
    check(&t, &task, &log, TaskState::Running);

    let fresh = t.reserve_probe("new", id(&other)).unwrap();
    assert!(t.publish_restored(row(&fresh, Some(&other))).is_err());
}

#[test]
fn quarantine_forbids_publication_even_after_protection() {
    let mut t = Table::new();
    let [log, _] = logs();
    let task = TaskRef {
        aid: 2,
        instance_id: "task".into(),
    };
    t.protect_scoped(&task, id(&log), Some(300)).unwrap();
    t.quarantine_recovery();
    assert!(t.publish_restored(row(&task, Some(&log))).is_err());
    assert!(t.scoped_view().read().unwrap().rows().next().is_none());
}

#[test]
fn publish_requires_exact_bound_probe_and_reserved_log() {
    let mut t = Table::new();
    let [log, other] = logs();
    let task = t.reserve_probe("first", id(&log)).unwrap();
    let attempt = || row(&task, Some(&log));
    assert_eq!(t.publish_probe(attempt(), 42), Err(abi::EINVAL));
    t.bind_scoped_child(&task, 42).unwrap();
    let ordinary = t.reserve_scoped("ordinary").unwrap();
    t.bind_scoped_child(&ordinary, 43).unwrap();
    assert_eq!(
        t.publish_probe(row(&ordinary, Some(&log)), 43),
        Err(abi::EINVAL)
    );
    t.register_scoped(row(&ordinary, None)).unwrap();
    assert!(t.record_scoped_exit(43, 0));
    assert_eq!(t.finish_probe(&ordinary, 43), Err(abi::EINVAL));
    assert_eq!(t.publish_probe(attempt(), 43), Err(abi::EINVAL));
    let mut wrong = task.clone();
    wrong.instance_id = "wrong".into();
    assert_eq!(
        t.publish_probe(row(&wrong, Some(&log)), 42),
        Err(abi::EINVAL)
    );
    let exited = row_with_state(&task, Some(&log), TaskState::Exited);
    assert_eq!(t.publish_probe(exited, 42), Err(abi::EINVAL));
    assert_eq!(t.publish_probe(row(&task, None), 42), Err(abi::EINVAL));
    assert_eq!(
        t.publish_probe(row(&task, Some(&other)), 42),
        Err(abi::EINVAL)
    );
    t.reserve_probe("second", id(&other)).unwrap();
    assert_eq!(
        t.publish_probe(row(&task, Some(&other)), 42),
        Err(abi::EINVAL)
    );
    t.publish_probe(attempt(), 42).unwrap();
    assert_eq!(t.publish_probe(attempt(), 42), Err(abi::EINVAL));
    check(&t, &task, &log, TaskState::Running);
}

#[test]
fn write_only_log_is_not_a_query_handle() {
    let path = std::env::temp_dir().join(format!("probe-log-{}", std::process::id()));
    let writer = File::options()
        .create_new(true)
        .write(true)
        .open(&path)
        .unwrap();
    let reader = File::open(&path).unwrap();
    #[cfg(target_os = "linux")]
    let path_only = {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;
        // On musl O_ACCMODE includes O_PATH. OpenOptions clears access-mode
        // bits from custom_flags, so create the actual path-only descriptor.
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is NUL terminated. O_PATH never creates a file.
        let fd = unsafe { libc::open(name.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: open returned a fresh descriptor with no other owner.
        let file = unsafe { File::from_raw_fd(fd) };
        // SAFETY: file remains open and F_GETFL takes no third argument.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        assert!(flags >= 0 && flags & libc::O_PATH != 0);
        file
    };
    std::fs::remove_file(path).unwrap();
    let mut t = Table::new();
    let restored = TaskRef {
        aid: 2,
        instance_id: "restored".into(),
    };
    t.protect_scoped(&restored, id(&writer), Some(301)).unwrap();
    assert!(t.publish_restored(row(&restored, Some(&writer))).is_err());
    t.publish_restored(row(&restored, Some(&reader))).unwrap();

    let mut t = Table::new();
    let task = t.reserve_probe("writer", id(&writer)).unwrap();
    t.bind_scoped_child(&task, 42).unwrap();
    assert_eq!(
        t.publish_probe(row(&task, Some(&writer)), 42),
        Err(abi::EINVAL)
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        t.publish_probe(row(&task, Some(&path_only)), 42),
        Err(abi::EINVAL)
    );
    t.publish_probe(row(&task, Some(&reader)), 42).unwrap();
}

#[test]
fn busy_publish_pins_identity_and_reconciles_early_exit_on_retry() {
    for taken in [false, true] {
        let mut t = Table::new();
        let [log, other] = logs();
        let task = t.reserve_probe("early", id(&log)).unwrap();
        t.bind_scoped_child(&task, 42).unwrap();
        let attempt = || row(&task, Some(&log));
        let view = t.scoped_view();
        let held = view.read().unwrap();
        assert_eq!(t.publish_probe(attempt(), 42), Err(abi::EAGAIN));
        assert!(held.rows().next().is_none());
        assert!(t.record_scoped_exit(42, 17));
        if taken {
            assert_eq!(t.take_scoped_exit(&task, 42), Ok(Some(17)));
        }
        drop(held);
        let mut foreign = attempt();
        foreign.owner.epoch += 1;
        assert_eq!(t.publish_probe(foreign, 42), Err(abi::EINVAL));
        let mut foreign = attempt();
        foreign.scope = "area-2".into();
        assert_eq!(t.publish_probe(foreign, 42), Err(abi::EINVAL));
        assert_eq!(
            t.publish_probe(row(&task, Some(&other)), 42),
            Err(abi::EINVAL)
        );
        t.publish_probe(attempt(), 42).unwrap();
        check(&t, &task, &log, TaskState::Exited);
        assert_eq!(t.take_scoped_exit(&task, 42), Ok((!taken).then_some(17)));
    }
}

#[test]
fn early_exit_releases_pid_only_after_receipt_and_terminal_publication() {
    for take_first in [true, false] {
        let mut t = Table::new();
        let [log, next] = logs();
        let old = t.reserve_probe("first", id(&log)).unwrap();
        let new = t.reserve_probe("next", id(&next)).unwrap();
        t.bind_scoped_child(&old, 42).unwrap();
        assert!(t.record_scoped_exit(42, 17));
        let publish = |t: &mut Table| t.publish_probe(row(&old, Some(&log)), 42).unwrap();
        let take = |t: &mut Table| assert_eq!(t.take_scoped_exit(&old, 42), Ok(Some(17)));
        if take_first {
            take(&mut t)
        } else {
            publish(&mut t)
        }
        assert_eq!(t.bind_scoped_child(&new, 42), Err(abi::EINVAL));
        if take_first {
            publish(&mut t)
        } else {
            take(&mut t)
        }
        t.bind_scoped_child(&new, 42).unwrap();
        t.publish_probe(row(&new, Some(&next)), 42).unwrap();
        assert!(t.record_scoped_exit(42, 23));
        assert_eq!(t.take_scoped_exit(&old, 42), Err(abi::EINVAL));
        assert_eq!(t.take_scoped_exit(&new, 42), Ok(Some(23)));
        check(&t, &old, &log, TaskState::Exited);
    }
}

#[test]
fn finish_is_nonblocking_and_cannot_follow_a_reused_pid() {
    let mut t = Table::new();
    let [log, next] = logs();
    let old = t.reserve_probe("first", id(&log)).unwrap();
    let new = t.reserve_probe("next", id(&next)).unwrap();
    t.bind_scoped_child(&old, 42).unwrap();
    t.publish_probe(row(&old, Some(&log)), 42).unwrap();
    assert_eq!(t.finish_probe(&old, 42), Err(abi::EINVAL));
    let view = t.scoped_view();
    let held = view.read().unwrap();
    assert!(t.record_scoped_exit(42, 17));
    assert_eq!(t.take_scoped_exit(&old, 42), Ok(Some(17)));
    assert_eq!(t.bind_scoped_child(&new, 42), Err(abi::EINVAL));
    assert_eq!(t.finish_probe(&new, 42), Err(abi::EINVAL));
    assert_eq!(t.finish_probe(&old, 43), Err(abi::EINVAL));
    t.finish_probe(&old, 42).unwrap();
    t.bind_scoped_child(&new, 42).unwrap();
    drop(held);
    t.publish_probe(row(&new, Some(&next)), 42).unwrap();
    assert_eq!(t.finish_probe(&old, 42), Err(abi::EINVAL));
    check(&t, &new, &next, TaskState::Running);
    assert!(t.record_scoped_exit(42, 23));
    assert_eq!(t.finish_probe(&old, 42), Err(abi::EINVAL));
    t.finish_probe(&new, 42).unwrap();
    assert_eq!(t.take_scoped_exit(&new, 42), Ok(Some(23)));
    check(&t, &old, &log, TaskState::Exited);
    check(&t, &new, &next, TaskState::Exited);
}

#[test]
fn reader_sees_waitpid_in_list_and_info_across_finish() {
    use crate::scoped::{
        query::{project, Projection},
        wire::{Request, Response},
    };
    let mut t = Table::new();
    let [log, _] = logs();
    let task = t.reserve_probe("live", id(&log)).unwrap();
    t.bind_scoped_child(&task, 42).unwrap();
    t.publish_probe(row(&task, Some(&log)), 42).unwrap();
    let view = t.scoped_view();
    let held = view.read().unwrap();
    let read = |req| {
        let Projection::Candidate(packet) = project(&held, &req, &grant(), 1001, 90).unwrap()
        else {
            panic!("owner denied");
        };
        wire::decode_response(&packet).unwrap()
    };
    let check_state = |expected| {
        let Response::List { tasks, .. } = read(Request::List {
            version: 1,
            request_id: "list".into(),
        }) else {
            panic!("expected list");
        };
        assert_eq!(
            tasks,
            vec![wire::TaskSummary {
                task: task.clone(),
                state: expected
            }]
        );
        let Response::Info { state, .. } = read(Request::Info {
            version: 1,
            request_id: "info".into(),
            aid: task.aid,
            instance_id: task.instance_id.clone(),
        }) else {
            panic!("expected info")
        };
        assert_eq!(state, expected);
    };
    assert_eq!(t.take_scoped_exit(&task, 42), Ok(None));
    assert_eq!(t.finish_probe(&task, 42), Err(abi::EINVAL));
    check_state(TaskState::Running);
    assert!(t.record_scoped_exit(42, 17));
    check_state(TaskState::Exited);
    t.finish_probe(&task, 42).unwrap();
    assert_eq!(t.take_scoped_exit(&task, 42), Ok(Some(17)));
    check_state(TaskState::Exited);
    assert_eq!(t.retire_scoped(&task), Err(abi::EAGAIN));
}

#[test]
fn reader_cannot_block_retirement_after_confirmed_pre_release_failure() {
    for registering in [false, true] {
        let mut t = Table::new();
        let [log, _] = logs();
        let task = t.reserve_probe("aborted", id(&log)).unwrap();
        t.bind_scoped_child(&task, 42).unwrap();
        let view = t.scoped_view();
        let held = view.read().unwrap();
        if registering {
            assert_eq!(
                t.publish_probe(row(&task, Some(&log)), 42),
                Err(abi::EAGAIN)
            );
        }
        assert!(t.record_scoped_exit(42, 125 << 8));
        assert_eq!(t.take_scoped_exit(&task, 42), Ok(Some(125 << 8)));
        t.retire_scoped(&task).unwrap();
        assert_eq!(t.finish_probe(&task, 42), Err(abi::EINVAL));
        assert!(held.rows().next().is_none());
        assert_eq!(
            t.publish_probe(row(&task, Some(&log)), 42),
            Err(abi::EINVAL)
        );
        assert!(!t.ordinary_log(99, id(&log)));
    }
}

#[test]
fn explicit_retirement_of_unpublished_probe_keeps_receipt_and_log_exclusion() {
    let mut t = Table::new();
    let [log, next] = logs();
    let old = t.reserve_probe("aborted", id(&log)).unwrap();
    let new = t.reserve_probe("next", id(&next)).unwrap();
    t.bind_scoped_child(&old, 42).unwrap();
    t.retire_scoped(&old).unwrap();
    assert!(t.record_scoped_exit(42, 17));
    assert_eq!(t.bind_scoped_child(&new, 42), Err(abi::EINVAL));
    assert_eq!(t.take_scoped_exit(&old, 42), Ok(Some(17)));
    t.bind_scoped_child(&new, 42).unwrap();
    assert!(!t.ordinary_log(99, id(&log)));
    assert_eq!(t.retire_scoped(&old), Err(abi::EINVAL));
}
