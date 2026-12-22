use super::*;
use crate::{
    checkpoint::Entry,
    runtime::{RuntimeEntry, RuntimeSnapshot},
};

use crate::scoped::{
    identity::{Grant, GrantRecord, Policy, ProcessIdentity},
    owned::OwnedTask,
    query::{project, Projection},
    wire::{self, Limits, Request, Response, TaskRef, TaskState, TaskSummary},
};
use std::{
    fs::File,
    sync::{Arc, Barrier, Mutex},
};

fn deep() -> Entry {
    Entry {
        name: "saved".into(),
        parent: 0,
        quota: Quota::default(),
        args: vec![],
        bundle_path: "/agents/saved".into(),
        suspend_deep: true,
        labels: BTreeMap::new(),
        ro_mounts: vec![],
    }
}

fn live(aid: Aid) -> RuntimeEntry {
    RuntimeEntry {
        aid,
        parent: 0,
        name: "ordinary".into(),
        state: AgentState::Running,
        quota: Quota::default(),
        pid: 100,
        cgroup: Some(format!("/cg/{aid}")),
        args: vec![],
        bundle_path: "/agents/ordinary".into(),
        privileged: false,
        labels: BTreeMap::new(),
        ro_mounts: vec![],
    }
}

#[test]
fn zero_is_never_an_agent_or_a_cleanup_candidate() {
    let mut t = Table::new();
    t.adopt_suspended(vec![(0, deep())]);
    assert!(t.snapshot().is_empty());
    let (registered, dead) = t.adopt_live(
        RuntimeSnapshot {
            next_aid: 0,
            entries: vec![live(0)],
        },
        |_| panic!("invalid aid reached pid check"),
    );
    assert!(registered.is_empty() && dead.is_empty());
    assert_eq!(t.runtime_snapshot().next_aid, 1);
}

#[test]
fn deep_max_does_not_wrap_the_allocator() {
    let mut t = Table::new();
    t.adopt_suspended(vec![(Aid::MAX, deep())]);
    assert_eq!(t.runtime_snapshot().next_aid, Aid::MAX);
}

#[test]
fn dead_runtime_max_survives_a_rolled_back_watermark() {
    let mut t = Table::new();
    t.adopt_live(
        RuntimeSnapshot {
            next_aid: 2,
            entries: vec![live(Aid::MAX)],
        },
        |_| false,
    );
    t.adopt_live(RuntimeSnapshot::default(), |_| false);
    assert_eq!(t.runtime_snapshot().next_aid, Aid::MAX);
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
    checked(record)
}

fn checked(record: GrantRecord) -> Grant {
    Policy::new(10, 20, &[30], &["probe"])
        .unwrap()
        .validate_current(&[record], Some(90))
        .unwrap()
        .remove(0)
}

fn row(task: TaskRef, log: Option<File>) -> OwnedTask {
    row_for(&grant(), task, log)
}

fn row_for(g: &Grant, task: TaskRef, log: Option<File>) -> OwnedTask {
    OwnedTask::new(
        g,
        task,
        TaskState::Exited,
        "probe".into(),
        g.limits.clone(),
        log,
        90,
    )
    .unwrap()
}

#[test]
fn registration_requires_the_exact_pending_reservation() {
    let mut t = Table::new();
    t.adopt_live(
        RuntimeSnapshot {
            next_aid: 1,
            entries: vec![live(1)],
        },
        |_| true,
    );
    assert_eq!(t.alloc_aid(), Some(2)); // 普通在途
    for aid in [1, 2, 3] {
        let fake = TaskRef {
            aid,
            instance_id: "reserved".into(),
        };
        assert!(t.register_scoped(row(fake, None)).is_err());
        assert!(!t.is_scoped(aid));
    }
    assert!(t.reserve_scoped("bad/id").is_err());
    let task = t.reserve_scoped("reserved").unwrap();
    assert_eq!(task.aid, 3);
    assert!(t.is_scoped(3));
    assert!(t.reserve_scoped("reserved").is_err());
    let other = TaskRef {
        aid: 3,
        instance_id: "wrong".into(),
    };
    assert!(t.register_scoped(row(other.clone(), None)).is_err());
    assert!(t.retire_scoped(&other).is_err());
    t.register_scoped(row(task.clone(), None)).unwrap();
    assert!(t.register_scoped(row(task, None)).is_err());
    assert_eq!(t.alloc_aid(), Some(4));
}

#[test]
fn shared_view_only_publishes_registered_rows_and_retirement_fences_old_resources() {
    let mut t = Table::new();
    let view = t.scoped_view();
    let list = || {
        let req = Request::List {
            version: 1,
            request_id: "q".into(),
        };
        let Projection::Candidate(packet) =
            project(&view.read().unwrap(), &req, &grant(), 1001, 90).unwrap()
        else {
            panic!("list denied")
        };
        let Response::List { tasks, .. } = wire::decode_response(&packet).unwrap() else {
            panic!("expected list")
        };
        tasks
    };
    let task = t.reserve_scoped("job").unwrap();
    assert!(list().is_empty());
    let log = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    t.register_scoped(row(task.clone(), Some(log.try_clone().unwrap())))
        .unwrap();
    assert_eq!(
        list(),
        vec![TaskSummary {
            task: task.clone(),
            state: TaskState::Exited
        }]
    );
    assert!(t.is_scoped(1));
    let held = view.read().unwrap();
    assert_eq!(t.retire_scoped(&task), Err(abi::EAGAIN));
    drop(held);
    t.retire_scoped(&task).unwrap();
    assert!(list().is_empty());
    assert!(t.is_scoped(1));
    assert!(t.register_scoped(row(task, None)).is_err());
    assert!(t.reserve_scoped("job").is_err());
    let next = t.reserve_scoped("next").unwrap();
    assert!(t.register_scoped(row(next.clone(), Some(log))).is_err());
    assert!(t.register_scoped(row(next, None)).is_err());
    let aborted = t.reserve_scoped("abort").unwrap();
    t.retire_scoped(&aborted).unwrap();
    assert!(t.register_scoped(row(aborted, None)).is_err());
    assert!(t.reserve_scoped("abort").is_err());
    t.adopt_live(RuntimeSnapshot::default(), |_| false);
    assert_eq!(t.alloc_aid(), Some(4));
}

#[test]
fn busy_registration_cannot_rebind_its_log_to_another_job() {
    let mut t = Table::new();
    let task = t.reserve_scoped("busy").unwrap();
    let view = t.scoped_view();
    let held = view.read().unwrap();
    let log = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let attempt = || row(task.clone(), Some(log.try_clone().unwrap()));
    assert_eq!(t.register_scoped(attempt()), Err(abi::EAGAIN));
    drop(held);
    let other = t.reserve_scoped("another").unwrap();
    assert!(t
        .register_scoped(row(other, Some(log.try_clone().unwrap())))
        .is_err());
    assert!(t.register_scoped(row(task.clone(), None)).is_err());
    t.register_scoped(attempt()).unwrap();
}

fn check_busy_retry(change: impl FnOnce(&mut GrantRecord), with_log: bool) {
    let original = grant();
    let mut changed = (*original).clone();
    change(&mut changed);
    let other = checked(changed);
    let mut t = Table::new();
    let task = t.reserve_scoped("retry").unwrap();
    let log =
        with_log.then(|| File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap());
    let attempt = |g| {
        row_for(
            g,
            task.clone(),
            log.as_ref().map(|f| f.try_clone().unwrap()),
        )
    };
    let view = t.scoped_view();
    let held = view.read().unwrap();
    assert_eq!(t.register_scoped(attempt(&original)), Err(abi::EAGAIN));
    drop(held);
    assert_eq!(t.register_scoped(attempt(&other)), Err(abi::EINVAL));
    t.register_scoped(attempt(&original)).unwrap();

    let req = Request::Info {
        version: 1,
        request_id: "q".into(),
        aid: task.aid,
        instance_id: task.instance_id.clone(),
    };
    let read = |g: &Grant| project(&view.read().unwrap(), &req, g, g.uid, 90).unwrap();
    assert!(matches!(read(&other), Projection::Denied(_)));
    let Projection::Candidate(packet) = read(&original) else {
        panic!("original owner denied")
    };
    assert!(
        matches!(wire::decode_response(&packet).unwrap(), Response::Info { task: got, .. } if got == task)
    );
}

#[test]
fn busy_retry_rejects_another_principal_with_the_same_log() {
    check_busy_retry(|r| r.principal = "b".into(), true);
}

#[test]
fn busy_retry_rejects_another_epoch() {
    check_busy_retry(|r| r.epoch += 1, true);
}

#[test]
fn busy_retry_rejects_another_scope() {
    check_busy_retry(|r| r.scope = "area-2".into(), true);
}

#[test]
fn busy_retry_rejects_a_uid_change_alone() {
    check_busy_retry(|r| r.uid += 1, true);
}

#[test]
fn busy_retry_rejects_another_principal_without_a_log() {
    check_busy_retry(|r| r.principal = "b".into(), false);
}

#[test]
fn interleaved_allocations_share_the_last_id_and_never_wrap() {
    let mut t = Table::new();
    t.adopt_live(
        RuntimeSnapshot {
            next_aid: Aid::MAX - 2,
            entries: vec![],
        },
        |_| false,
    );
    assert_eq!(t.alloc_aid(), Some(Aid::MAX - 2));
    assert_eq!(t.reserve_scoped("last").unwrap().aid, Aid::MAX - 1);
    t.adopt_live(RuntimeSnapshot::default(), |_| false);
    assert_eq!(t.alloc_aid(), None);
    assert_eq!(t.reserve_scoped("overflow"), Err(abi::EAGAIN));
    assert!(!t.is_scoped(Aid::MAX));
}

#[test]
fn concurrent_ordinary_and_scoped_requests_share_one_sequence() {
    let table = Arc::new(Mutex::new(Table::new()));
    let start = Arc::new(Barrier::new(8));
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let (table, start) = (table.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                let mut t = table.lock().unwrap();
                if i % 2 == 0 {
                    t.alloc_aid().unwrap()
                } else {
                    t.reserve_scoped(&format!("job-{i}")).unwrap().aid
                }
            })
        })
        .collect();
    let mut ids: Vec<_> = threads.into_iter().map(|h| h.join().unwrap()).collect();
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(table.lock().unwrap().is_scoped(*id), i % 2 != 0);
    }
    ids.sort_unstable();
    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn deep_does_not_adopt_pending_or_retired_tasks() {
    let mut t = Table::new();
    t.reserve_scoped("pending").unwrap();
    let retired = t.reserve_scoped("retired").unwrap();
    t.retire_scoped(&retired).unwrap();
    let registered = t.adopt_suspended(vec![
        (0, deep()),
        (1, deep()),
        (2, deep()),
        (
            3,
            Entry {
                parent: 1,
                ..deep()
            },
        ),
    ]);
    assert_eq!(
        registered.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(),
        vec![(3, 0)]
    );
    assert_eq!(t.cgroup_keep_aids(), [1, 2, 3].into());
    assert_eq!(
        t.snapshot()
            .iter()
            .map(|a| (a.aid, a.parent))
            .collect::<Vec<_>>(),
        vec![(3, 0)]
    );
    assert!(t.subtree_live(1).is_empty());
    assert_eq!(t.alloc_aid(), Some(4));
}

#[test]
fn recovery_fences_scoped_ids_before_pid_gateway_and_cgroup_work() {
    let mut t = Table::new();
    t.reserve_scoped("pending").unwrap();
    let task = t.reserve_scoped("done").unwrap();
    t.register_scoped(row(task, None)).unwrap();
    let entries = vec![
        live(1),
        live(2),
        RuntimeEntry {
            pid: 101,
            parent: 1,
            ..live(3)
        },
        RuntimeEntry {
            cgroup: Some("/sys/fs/cgroup/agents/2".into()),
            ..live(4)
        },
        RuntimeEntry {
            pid: 102,
            ..live(5)
        },
    ];
    let (registered, dead) = t.adopt_live(
        RuntimeSnapshot {
            next_aid: 1,
            entries,
        },
        |pid| {
            assert_ne!(pid, 100, "scoped conflicts must not reach pid checks");
            pid == 101
        },
    );
    assert_eq!(
        registered.iter().map(|r| (r.0, r.1)).collect::<Vec<_>>(),
        vec![(3, 0)]
    );
    assert_eq!(dead, vec![PathBuf::from("/cg/5")]);
    assert_eq!(t.runtime_snapshot().next_aid, 6);
    assert_eq!(t.cgroup_keep_aids(), [1, 2, 3].into());
}

#[test]
fn ordinary_exports_do_not_include_scoped_rows() {
    let mut t = Table::new();
    t.adopt_live(
        RuntimeSnapshot {
            next_aid: 1,
            entries: vec![live(1)],
        },
        |_| true,
    );
    let task = t.reserve_scoped("hidden").unwrap();
    t.register_scoped(row(task, None)).unwrap();
    assert_eq!(t.subtree_live(1), vec![1]);
    assert!(t.subtree_live(2).is_empty());
    let dir = std::env::temp_dir().join(format!("rongos-allocator-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let proc = dir.join("proc");
    let path = dir.join("runtime.json");
    crate::procexport::sync(&proc, &t.snapshot());
    crate::runtime::save_runtime(&path, &t.runtime_snapshot()).unwrap();
    assert!(proc.join("1").is_file());
    assert!(!proc.join("2").exists());
    assert_eq!(
        crate::runtime::load_runtime(&path),
        RuntimeSnapshot {
            next_aid: 3,
            entries: vec![live(1)]
        }
    );
    std::fs::remove_dir_all(dir).unwrap();
}
