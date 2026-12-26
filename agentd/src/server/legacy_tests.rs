use super::*;
use crate::{
    auth::PeerCred,
    runtime::{RuntimeEntry, RuntimeSnapshot},
    scoped::{
        identity::{GrantRecord, Policy, ProcessIdentity},
        owned::OwnedTask,
        wire::{Limits, TaskRef, TaskState},
    },
    table::Launch,
};
use std::{
    fs::{self, File},
    os::unix::fs::symlink,
};

// These legacy cases have no managed cgroup and must never schedule a rollback.
fn route_exit(t: &mut Table, pid: u32, status: i32) -> bool {
    match super::route_exit(t, pid, status) {
        ExitAction::Consumed => false,
        ExitAction::Publish => true,
        ExitAction::Cleanup(_) => panic!("unexpected cgroup cleanup"),
    }
}

fn begin(t: &mut Table, pid: u32, output: Option<&LogOutput<'_>>) -> Launch {
    let child = Launch::new(pid);
    t.begin_launch(&child, output.map(|log| log.file.as_raw_fd()));
    child
}

struct Fixture(PathBuf, Arc<Ctx>);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture() -> Fixture {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "legacy-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let ctx = Arc::new(Ctx {
        table: Mutex::new(Table::new()),
        cv: Condvar::new(),
        proc_dir: dir.join("proc"),
        runtime_path: dir.join("runtime.json"),
        exits: exit_queue::ExitQueue::new(&dir.join("runtime.json")),
        cgroup_enabled: false,
        suspend_timeout: Duration::ZERO,
        metrics: Arc::default(),
        audit: None,
        agent_log_dir: Some(dir.clone()),
        template_dir: Some(dir.join("templates")),
        recovered_templates: Vec::new(),
    });
    Fixture(dir, ctx)
}

fn row(task: &TaskRef, log: Option<File>) -> OwnedTask {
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
    let g = Policy::new(10, 20, &[30], &["probe"])
        .unwrap()
        .validate_current(&[record], Some(90))
        .unwrap()
        .remove(0);
    OwnedTask::new(
        &g,
        task.clone(),
        TaskState::Running,
        "probe".into(),
        g.limits.clone(),
        log,
        90,
    )
    .unwrap()
}

fn peer(uid: u32) -> Option<PeerCred> {
    Some(PeerCred {
        uid,
        gid: uid,
        pid: 0,
    })
}

fn logs(aid: Aid) -> Request {
    Request::Logs { aid, tail_lines: 1 }
}

fn assert_hidden(ctx: &Arc<Ctx>, aid: Aid) {
    let requests = [
        logs(aid),
        Request::Info { aid },
        Request::Wait { aid },
        Request::Kill { aid, tree: false },
        Request::Kill { aid, tree: true },
        Request::Suspend { aid, deep: false },
        Request::Suspend { aid, deep: true },
        Request::Resume { aid },
        Request::Checkpoint {
            aid,
            payload: vec![],
            suspend: false,
        },
        Request::Checkpoint {
            aid,
            payload: vec![],
            suspend: true,
        },
        Request::Spawn(AgentSpec {
            parent: aid,
            ..Default::default()
        }),
    ];
    for cred in [peer(0), peer(crate::auth::self_uid()), peer(34567), None] {
        for req in &requests {
            let response = handle(ctx, cred, req.clone());
            assert!(
                matches!(
                    response,
                    Response::Err {
                        code: abi::ESRCH,
                        ..
                    }
                ),
                "{req:?} {cred:?}: {response:?}"
            );
        }
    }
}

#[test]
fn every_management_target_and_parent_is_hidden_across_reservation_states() {
    let Fixture(dir, ctx) = &fixture();
    fs::write(dir.join("1.log"), b"legacy").unwrap();
    let task = ctx
        .table
        .lock()
        .unwrap()
        .reserve_scoped("test-one")
        .unwrap();
    assert_hidden(ctx, task.aid);
    let owned = row(&task, None);
    ctx.table.lock().unwrap().register_scoped(owned).unwrap();
    assert_hidden(ctx, task.aid);
    let mut t = ctx.table.lock().unwrap();
    assert!(t.subtree_live(task.aid).is_empty());
    assert!(t
        .reap_expired_zombies(std::time::Instant::now() + crate::table::ZOMBIE_GRACE)
        .is_empty());
    t.retire_scoped(&task).unwrap();
    let cancelled = t.reserve_scoped("cancelled").unwrap();
    t.retire_scoped(&cancelled).unwrap();
    drop(t);
    assert_hidden(ctx, task.aid);
    assert_hidden(ctx, cancelled.aid);
    assert!(!ctx.runtime_path.exists());
}

#[test]
fn log_aliases_are_hidden_even_during_busy_registration_and_after_retirement() {
    let Fixture(dir, ctx) = &fixture();
    let path = dir.join("private");
    fs::write(&path, b"test").unwrap();
    fs::hard_link(&path, dir.join("42.log")).unwrap();
    symlink(&path, dir.join("43.log")).unwrap();
    let task = ctx.table.lock().unwrap().reserve_scoped("owner").unwrap();
    let view = ctx.table.lock().unwrap().scoped_view();
    let reader = view.read().unwrap();
    let owned = || row(&task, Some(File::open(&path).unwrap()));
    let check = || {
        for aid in [42, 43] {
            assert!(matches!(
                handle(ctx, peer(0), logs(aid)),
                Response::Err {
                    code: abi::ESRCH,
                    ..
                }
            ));
        }
    };
    assert_eq!(
        ctx.table.lock().unwrap().register_scoped(owned()),
        Err(abi::EAGAIN)
    );
    check();
    drop(reader);
    ctx.table.lock().unwrap().register_scoped(owned()).unwrap();
    check();
    ctx.table.lock().unwrap().retire_scoped(&task).unwrap();
    check();
    fs::remove_file(dir.join("42.log")).unwrap();
    fs::write(dir.join("42.log"), b"ordinary").unwrap();
    assert_eq!(
        handle(ctx, peer(0), logs(42)),
        Response::Logs("ordinary".into())
    );
}

fn live(aid: Aid, pid: u32) -> RuntimeEntry {
    RuntimeEntry {
        aid,
        parent: 0,
        name: "ordinary".into(),
        state: AgentState::Running,
        quota: Default::default(),
        pid,
        cgroup: None,
        args: vec![],
        bundle_path: String::new(),
        privileged: false,
        labels: Default::default(),
        ro_mounts: vec![],
    }
}

#[test]
fn publish_list_and_wait_keep_only_ordinary_tasks_and_their_history() {
    let Fixture(dir, ctx) = &fixture();
    let mut t = ctx.table.lock().unwrap();
    let task = t.reserve_scoped("hidden").unwrap();
    t.register_scoped(row(&task, None)).unwrap();
    let mut ordinary = live(2, 200);
    ordinary.parent = task.aid;
    let (accounts, _) = t.adopt_live(
        RuntimeSnapshot {
            next_aid: 3,
            entries: vec![ordinary],
        },
        |_| true,
    );
    assert_eq!((accounts.len(), accounts[0].0, accounts[0].1), (1, 2, 0));
    assert_eq!(t.subtree_live(2), [2]);
    drop(t);
    let counts = ordinary_counts(ctx);
    assert_eq!(
        (
            counts.running,
            counts.suspended_light,
            counts.suspended_deep,
            counts.zombie
        ),
        (1, 0, 0, 0)
    );
    fs::create_dir(&ctx.proc_dir).unwrap();
    fs::write(ctx.proc_dir.join("1"), "stale").unwrap();
    publish(ctx);
    assert!(!ctx.proc_dir.join("1").exists());
    assert!(fs::read_to_string(ctx.proc_dir.join("2"))
        .unwrap()
        .contains("name=ordinary\n"));
    let runtime = crate::runtime::load_runtime(&ctx.runtime_path);
    assert_eq!(runtime.entries.len(), 1);
    assert_eq!(runtime.entries[0].aid, 2);
    assert!(
        matches!(handle(ctx, peer(0), Request::List), Response::List(v) if v.len() == 1 && v[0].aid == 2)
    );
    fs::write(dir.join("2.log"), b"done\n").unwrap();
    assert!(route_exit(&mut ctx.table.lock().unwrap(), 200, 0));
    assert!(
        matches!(handle(ctx, peer(0), Request::Wait { aid: 2 }), Response::Status(st) if st.code == Some(0))
    );
    assert_eq!(
        handle(ctx, peer(0), logs(2)),
        Response::Logs("done\n".into())
    );
}

fn bundle(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("manifest.toml"), "name='ordinary'\nentry='file'\n").unwrap();
    fs::write(dir.join("file"), b"fixture").unwrap();
}

fn spawn_request(bundle: &Path) -> Request {
    // An absent ordinary parent keeps a regression from allocating or executing.
    Request::Spawn(AgentSpec {
        parent: 999,
        bundle_path: bundle.to_str().unwrap().into(),
        ..Default::default()
    })
}

fn template_conflicts(dir: &Path, protected: &Path, alias: PathBuf) -> Vec<PathBuf> {
    let mut paths = vec![
        protected.to_path_buf(),
        alias,
        dir.join("templates-other/../templates/probe"),
        dir.to_path_buf(),
    ];
    for file in ["manifest.toml", "file"] {
        for hard in [true, false] {
            let other = dir.join(format!("alias-{file}-{hard}"));
            bundle(&other);
            fs::remove_file(other.join(file)).unwrap();
            if hard {
                fs::hard_link(protected.join(file), other.join(file)).unwrap();
            } else {
                symlink(protected.join(file), other.join(file)).unwrap();
            }
            paths.push(other);
        }
    }
    paths
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn unavailable_default_preserves_ordinary_execution_and_real_roots() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    let Fixture(dir, ctx) = &fixture();
    let blocked = dir.join("blocked");
    let default = blocked.join("templates");
    let expected = if unsafe { libc::geteuid() } == 0 {
        fs::write(&blocked, b"not a directory").unwrap();
        libc::ENOTDIR
    } else {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir(&blocked).unwrap();
        fs::set_permissions(&blocked, fs::Permissions::from_mode(0o600)).unwrap();
        libc::EACCES
    };
    assert_eq!(
        default.canonicalize().unwrap_err().raw_os_error(),
        Some(expected)
    );
    let protected = dir.join("templates/probe");
    bundle(&protected);
    let alias = dir.join("alias");
    symlink(&protected, &alias).unwrap();
    for (name, custom) in [("plain", None), ("custom", ctx.template_dir.as_deref())] {
        let ordinary = dir.join(name);
        bundle(&ordinary);
        let file = ordinary.join("file");
        fs::copy("/bin/sh", &file).unwrap();
        let (_, entry) = manifest::load_with_default(&ordinary, custom, &default).unwrap();
        assert!(manifest::load_with_default(&ordinary, Some(&default), &default).is_err());
        assert_eq!(entry.argv0(), file.canonicalize().unwrap());
        fs::remove_file(&file).unwrap();
        symlink(protected.join("file"), &file).unwrap();
        let pid = crate::spawn::fork_exec_named(
            entry.exec_path(),
            entry.argv0(),
            &["-c".into(), "exit 19".into()],
            &[],
            &crate::sandbox::SandboxPolicy::disabled(),
            None,
            &[],
            crate::spawn::LaunchMode::Standalone(None),
        )
        .unwrap()
        .pid as i32;
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert_eq!(status, 19 << 8);
    }
    fs::write(
        dir.join("manifest.toml"),
        "name='parent'\nentry='alias/file'\n",
    )
    .unwrap();
    fs::create_dir(dir.join("templates-other")).unwrap();
    let conflicts = template_conflicts(dir, &protected, alias);
    let real_default = dir.join("real-default");
    symlink(dir.join("templates"), &real_default).unwrap();
    for path in conflicts {
        for (root, custom) in [
            (&default, ctx.template_dir.as_deref()),
            (&real_default, None),
        ] {
            assert!(
                matches!(manifest::load_with_default(&path, custom, root),
                Err(reason) if reason == "受限模板不可用于普通任务"),
                "{path:?}"
            );
        }
    }
}

#[test]
fn templates_cannot_be_loaded_through_bundle_manifest_or_entry_aliases() {
    let Fixture(dir, ctx) = &fixture();
    let protected = dir.join("templates/probe");
    bundle(&protected);
    let adjacent = dir.join("templates-other");
    bundle(&adjacent);
    fs::hard_link(adjacent.join("file"), dir.join("ordinary-link")).unwrap();
    assert!(matches!(
        handle(ctx, peer(0), spawn_request(&adjacent)),
        Response::Err {
            code: abi::ESRCH,
            ..
        }
    ));
    let alias = dir.join("alias");
    symlink(&protected, &alias).unwrap();
    fs::write(
        dir.join("manifest.toml"),
        "name='parent'\nentry='templates/probe/file'\n",
    )
    .unwrap();
    let paths = template_conflicts(dir, &protected, alias);
    for path in paths {
        let result = handle(ctx, peer(0), spawn_request(&path));
        assert!(
            matches!(&result, Response::Err { code: abi::EINVAL, message } if message == "受限模板不可用于普通任务"),
            "{path:?}: {result:?}"
        );
    }
    assert_eq!(ctx.table.lock().unwrap().runtime_snapshot().next_aid, 1);
}

#[test]
fn deep_resume_rechecks_protected_templates_before_creating_resources() {
    let Fixture(dir, ctx) = &fixture();
    let protected = dir.join("templates/probe");
    bundle(&protected);
    let alias = dir.join("saved");
    symlink(&protected, &alias).unwrap();
    let entry = crate::checkpoint::Entry {
        name: "ordinary".into(),
        parent: 0,
        quota: Default::default(),
        args: vec!["\0".into()], // fail before fork even if the template fence regresses
        bundle_path: alias.to_str().unwrap().into(),
        suspend_deep: true,
        labels: Default::default(),
        ro_mounts: vec![],
    };
    ctx.table.lock().unwrap().adopt_suspended(vec![(1, entry)]);
    let response = handle(ctx, peer(0), Request::Resume { aid: 1 });
    assert!(
        matches!(&response, Response::Err { code: abi::EINVAL, message } if message.contains("受限模板不可用于普通任务")),
        "{response:?}"
    );
    assert_eq!(
        ctx.table.lock().unwrap().get(1).unwrap().state,
        AgentState::Suspended { deep: true }
    );
    assert!(!ctx.runtime_path.exists());
}

#[cfg(target_os = "linux")]
fn check_ordinary_argv0(resume: bool) {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    let Fixture(dir, ctx) = &fixture();
    bundle(&dir.join("templates/probe"));
    let ordinary = dir.join("ordinary");
    bundle(&ordinary);
    // Same Linux shell fixture as tests/common::copy_shell_fixture. With -c and
    // no command name the shell reports the actual argv[0] as $0.
    let executable = ordinary.join("file");
    fs::copy("/bin/sh", &executable).unwrap();
    let alias = dir.join("alias");
    symlink(&ordinary, &alias).unwrap();
    let bundle_path = alias.to_str().unwrap().to_owned();
    let args = vec!["-c".into(), "printf '%s' \"$0\"".into()];
    if resume {
        let entry = crate::checkpoint::Entry {
            name: "ordinary".into(),
            parent: 0,
            quota: Default::default(),
            args,
            bundle_path,
            suspend_deep: true,
            labels: Default::default(),
            ro_mounts: vec![],
        };
        ctx.table.lock().unwrap().adopt_suspended(vec![(1, entry)]);
        assert_eq!(
            handle(ctx, peer(0), Request::Resume { aid: 1 }),
            Response::Ok
        );
    } else {
        let spec = AgentSpec {
            bundle_path,
            args,
            ..Default::default()
        };
        assert_eq!(
            handle(ctx, peer(0), Request::Spawn(spec)),
            Response::Spawned(1)
        );
    }
    let pid = ctx.table.lock().unwrap().get(1).unwrap().pid.unwrap() as i32;
    // The parent has returned, but the child owns the redirected descriptors
    // until reaping. No daemon fd needs to stay open during that interval.
    let task = ctx.table.lock().unwrap().reserve_scoped("first").unwrap();
    let owned = row(&task, Some(File::open(dir.join("1.log")).unwrap()));
    let conflict = ctx.table.lock().unwrap().register_scoped(owned);
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    assert_eq!(
        fs::read_to_string(dir.join("1.log")).unwrap(),
        executable.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(conflict, Err(abi::EINVAL));
    assert!(route_exit(
        &mut ctx.table.lock().unwrap(),
        pid as u32,
        status
    ));
    let next = ctx.table.lock().unwrap().reserve_scoped("second").unwrap();
    let owned = row(&next, Some(File::open(dir.join("1.log")).unwrap()));
    ctx.table.lock().unwrap().register_scoped(owned).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn protected_spawn_keeps_canonical_argv0() {
    check_ordinary_argv0(false);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn protected_deep_resume_keeps_canonical_argv0() {
    check_ordinary_argv0(true);
}

#[cfg(target_os = "linux")]
#[test]
fn checked_entry_survives_replacement_with_template_link() {
    let Fixture(dir, ctx) = &fixture();
    let ordinary = dir.join("sibling");
    let protected = dir.join("templates/probe");
    bundle(&ordinary);
    bundle(&protected);
    fs::write(protected.join("file"), b"protected").unwrap();
    let (_, entry) = manifest::load_ordinary(&ordinary, ctx.template_dir.as_deref()).unwrap();
    fs::remove_file(ordinary.join("file")).unwrap();
    symlink(protected.join("file"), ordinary.join("file")).unwrap();
    assert_eq!(fs::read(entry.exec_path()).unwrap(), b"fixture");
}

#[test]
fn bound_exits_are_recorded_once_even_before_registration_or_under_a_reader() {
    let Fixture(_, ctx) = &fixture();
    let mut t = ctx.table.lock().unwrap();
    for (pid, stage) in [(500, "early"), (501, "registered"), (502, "cancelled")] {
        let task = t.reserve_scoped(stage).unwrap();
        t.bind_scoped_child(&task, pid).unwrap();
        if stage == "registered" {
            t.register_scoped(row(&task, None)).unwrap();
        } else if stage == "cancelled" {
            t.retire_scoped(&task).unwrap();
        }
        let view = t.scoped_view();
        let _reader = view.read().unwrap();
        assert!(
            !route_exit(&mut t, pid, 7 << 8),
            "must not publish ordinary state"
        );
        assert!(!t.has_launches());
        assert!(t.agents.is_empty());
        let mut wrong = task.clone();
        wrong.instance_id = "other".into();
        assert!(t.take_scoped_exit(&wrong, pid).is_err());
        assert!(t.take_scoped_exit(&task, pid + 1).is_err());
        assert_eq!(t.take_scoped_exit(&task, pid), Ok(Some(7 << 8)));
        assert_eq!(t.take_scoped_exit(&task, pid), Ok(None));
        drop(_reader);
        if stage == "early" {
            assert!(t.register_scoped(row(&task, None)).is_err());
        }
        let other = t.reserve_scoped(&format!("next-{stage}")).unwrap();
        assert!(t.bind_scoped_child(&other, pid).is_err());
        assert!(t.bind_scoped_child(&task, pid + 10).is_err());
    }
    assert!(t
        .reap_expired_zombies(std::time::Instant::now() + crate::table::ZOMBIE_GRACE)
        .is_empty());
}

#[test]
fn binding_rejects_conflicts_and_never_claims_ordinary_pending_exits() {
    let mut t = Table::new();
    let task = t.reserve_scoped("owner").unwrap();
    let other = t.reserve_scoped("other").unwrap();
    let retired = t.reserve_scoped("retired").unwrap();
    t.retire_scoped(&retired).unwrap();
    let mut wrong = other.clone();
    wrong.aid = task.aid;
    assert!(t.bind_scoped_child(&wrong, 500).is_err());
    assert!(t.bind_scoped_child(&retired, 500).is_err());
    t.adopt_live(
        RuntimeSnapshot {
            next_aid: 6,
            entries: vec![live(4, 404)],
        },
        |_| true,
    );
    let child = begin(&mut t, 405, None);
    assert!(!route_exit(&mut t, 405, 9 << 8));
    for pid in [0, 1, u32::MAX, 404, 405] {
        assert!(t.bind_scoped_child(&task, pid).is_err());
    }
    assert_eq!(t.finish_launch(child), Some(9 << 8));
    t.bind_scoped_child(&task, 500).unwrap();
    assert!(t.bind_scoped_child(&task, 501).is_err());
    assert!(t.bind_scoped_child(&other, 500).is_err());
    let (accounts, cleanup) = t.adopt_live(
        RuntimeSnapshot {
            next_aid: 7,
            entries: vec![live(6, 500)],
        },
        |_| panic!("bound PID cannot be adopted"),
    );
    assert!(accounts.is_empty() && cleanup.is_empty());
    assert!(!route_exit(&mut t, 500, 0));
    assert_eq!(t.take_scoped_exit(&task, 500), Ok(Some(0)));
    assert_eq!(t.get(4).unwrap().state, AgentState::Running);
    assert!(!t.has_launches());
    // A later waitpid for a reused numeric PID belongs to a fresh ordinary child.
    let reused = begin(&mut t, 500, None);
    assert!(!route_exit(&mut t, 500, 6 << 8));
    assert_eq!(t.finish_launch(reused), Some(6 << 8));
    assert_eq!(t.take_scoped_exit(&task, 500), Ok(None));
}

#[test]
fn ordinary_output_cannot_append_to_a_scoped_log() {
    let Fixture(dir, ctx) = &fixture();
    let private = dir.join("private");
    fs::write(&private, b"private").unwrap();
    let task = ctx
        .table
        .lock()
        .unwrap()
        .reserve_scoped("log-owner")
        .unwrap();
    let owned = row(&task, Some(File::open(&private).unwrap()));
    ctx.table.lock().unwrap().register_scoped(owned).unwrap();
    fs::hard_link(&private, dir.join("2.log")).unwrap();
    symlink(&private, dir.join("3.log")).unwrap();
    for aid in [2, 3] {
        assert!(ordinary_output(ctx, aid).is_err());
    }
    let output = ordinary_output(ctx, 4).unwrap().unwrap();
    fs::rename(dir.join("4.log"), dir.join("original")).unwrap();
    symlink(&private, dir.join("4.log")).unwrap();
    use std::io::Write;
    (&output.file).write_all(b"ordinary").unwrap();
    assert_eq!(fs::read(dir.join("original")).unwrap(), b"ordinary");
    assert_eq!(fs::read(private).unwrap(), b"private");
}

#[test]
fn first_scoped_registration_refuses_an_already_pinned_ordinary_inode() {
    let Fixture(dir, ctx) = &fixture();
    let aid = ctx.table.lock().unwrap().alloc_aid().unwrap();
    let path = dir.join("1.log");
    fs::write(&path, b"ordinary").unwrap();
    let output = ordinary_output(ctx, aid).unwrap().unwrap();
    let alias = dir.join("private");
    fs::hard_link(&path, &alias).unwrap();
    let task = ctx.table.lock().unwrap().reserve_scoped("first").unwrap();
    let owned = row(&task, Some(File::open(&alias).unwrap()));
    assert_eq!(
        ctx.table.lock().unwrap().register_scoped(owned),
        Err(abi::EINVAL)
    );
    drop(output); // failed spawn releases its in-flight claim
    let next = ctx.table.lock().unwrap().reserve_scoped("second").unwrap();
    let owned = row(&next, Some(File::open(&alias).unwrap()));
    ctx.table.lock().unwrap().register_scoped(owned).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn first_scoped_registration_cannot_redirect_prepared_output() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    let Fixture(dir, ctx) = &fixture();
    let aid = ctx.table.lock().unwrap().alloc_aid().unwrap();
    let path = dir.join("1.log");
    fs::write(&path, b"").unwrap();
    let output = ordinary_output(ctx, aid).unwrap().unwrap();
    fs::rename(&path, dir.join("original")).unwrap();
    fs::write(&path, b"private").unwrap();
    let task = ctx.table.lock().unwrap().reserve_scoped("first").unwrap();
    let owned = row(&task, Some(File::open(&path).unwrap()));
    ctx.table.lock().unwrap().register_scoped(owned).unwrap();
    let pid = crate::spawn::fork_exec_named(
        Path::new("/bin/sh"),
        Path::new("/bin/sh"),
        &["-c".into(), "printf ordinary; printf err >&2".into()],
        &[],
        &crate::sandbox::SandboxPolicy::disabled(),
        Some(output.target()),
        &[],
        crate::spawn::LaunchMode::Standalone(None),
    )
    .unwrap()
    .pid as i32;
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 0);
    assert_eq!(fs::read_to_string(&path).unwrap(), "private");
    assert_eq!(
        fs::read_to_string(dir.join("original")).unwrap(),
        "ordinaryerr"
    );
}

#[test]
fn unavailable_optional_output_is_disabled_even_with_reservations() {
    let Fixture(dir, ctx) = &fixture();
    ctx.table.lock().unwrap().reserve_scoped("first").unwrap();
    fs::create_dir(dir.join("2.log")).unwrap();
    assert!(matches!(ordinary_output(ctx, 2), Ok(None)));
    symlink(dir.join("missing"), dir.join("3.log")).unwrap();
    assert!(matches!(ordinary_output(ctx, 3), Ok(None)));
    assert!(!dir.join("missing").exists());
}

#[cfg(target_os = "linux")]
fn check_unavailable_output(resume: bool) {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    let mut fixture = fixture();
    let Fixture(dir, ctx) = &mut fixture;
    bundle(&dir.join("templates/probe"));
    let ordinary = dir.join("ordinary");
    bundle(&ordinary);
    fs::copy("/bin/sh", ordinary.join("file")).unwrap();
    ctx.table.lock().unwrap().reserve_scoped("first").unwrap();
    if resume {
        fs::create_dir(dir.join("2.log")).unwrap(); // open fails
    } else {
        fs::write(dir.join("blocked"), b"not a directory").unwrap();
        Arc::get_mut(ctx).unwrap().agent_log_dir = Some(dir.join("blocked/logs"));
        // mkdir fails
    }
    let args = vec!["-c".into(), "exit 17".into()];
    let bundle_path = ordinary.to_str().unwrap().to_owned();
    if resume {
        let entry = crate::checkpoint::Entry {
            name: "ordinary".into(),
            parent: 0,
            quota: Default::default(),
            args,
            bundle_path,
            suspend_deep: true,
            labels: Default::default(),
            ro_mounts: vec![],
        };
        ctx.table.lock().unwrap().adopt_suspended(vec![(2, entry)]);
        assert_eq!(
            handle(ctx, peer(0), Request::Resume { aid: 2 }),
            Response::Ok
        );
    } else {
        let spec = AgentSpec {
            bundle_path,
            args,
            ..Default::default()
        };
        assert_eq!(
            handle(ctx, peer(0), Request::Spawn(spec)),
            Response::Spawned(2)
        );
    }
    let pid = ctx.table.lock().unwrap().get(2).unwrap().pid.unwrap() as i32;
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert_eq!(status, 17 << 8);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn ordinary_spawn_with_unavailable_output() {
    check_unavailable_output(false);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn ordinary_deep_resume_with_unavailable_output() {
    check_unavailable_output(true);
}

#[test]
fn early_exit_releases_only_its_own_output_claim() {
    let Fixture(dir, ctx) = &fixture();
    let path = dir.join("1.log");
    let first = ordinary_output(ctx, 1).unwrap().unwrap();
    fs::hard_link(&path, dir.join("2.log")).unwrap();
    let second = ordinary_output(ctx, 2).unwrap().unwrap();
    let mut t = ctx.table.lock().unwrap();
    let one = begin(&mut t, 901, Some(&first));
    assert!(!route_exit(&mut t, 901, 0));
    assert_eq!(t.finish_launch(one), Some(0));
    let two = begin(&mut t, 902, Some(&second));
    assert_eq!(t.finish_launch(two), None);
    let task = t.reserve_scoped("first").unwrap();
    assert_eq!(
        t.register_scoped(row(&task, Some(File::open(&path).unwrap()))),
        Err(abi::EINVAL)
    );
    assert!(!route_exit(&mut t, 902, 0));
    let next = t.reserve_scoped("second").unwrap();
    t.register_scoped(row(&next, Some(File::open(&path).unwrap())))
        .unwrap();
}

// The original child has been collected. Delay checkpoint completion until
// a fresh ordinary child has already reused its PID.
#[test]
fn deep_completion_cannot_release_a_reused_pids_new_writer() {
    let Fixture(dir, ctx) = &fixture();
    assert_eq!(ctx.table.lock().unwrap().alloc_aid(), Some(1));
    assert_eq!(ctx.table.lock().unwrap().alloc_aid(), Some(2));
    let old = ordinary_output(ctx, 1).unwrap().unwrap();
    let new = ordinary_output(ctx, 2).unwrap().unwrap();
    let pid = 901;
    let mut t = ctx.table.lock().unwrap();
    let first = begin(&mut t, pid, Some(&old));
    assert_eq!(t.finish_launch(first), None);
    let receipt = t.expect_deep_exit(pid);
    assert!(!route_exit(&mut t, pid, libc::SIGKILL));
    assert!(!t.has_launches());
    let second = begin(&mut t, pid, Some(&new));
    assert_eq!(t.finish_launch(second), None);
    drop(t);
    receipt.try_recv().unwrap();
    let mut t = ctx.table.lock().unwrap();
    let task = t.reserve_scoped("old-file").unwrap();
    t.register_scoped(row(&task, Some(File::open(dir.join("1.log")).unwrap())))
        .unwrap();
    let next = t.reserve_scoped("new-file").unwrap();
    assert_eq!(
        t.register_scoped(row(&next, Some(File::open(dir.join("2.log")).unwrap()))),
        Err(abi::EINVAL)
    );
    assert!(!route_exit(&mut t, pid, 0));
    let last = t.reserve_scoped("released-file").unwrap();
    t.register_scoped(row(&last, Some(File::open(dir.join("2.log")).unwrap())))
        .unwrap();
}

#[test]
fn deep_completion_cannot_consume_a_reused_pids_new_early_exit() {
    let Fixture(_, ctx) = &fixture();
    let pid = 902;
    let mut t = ctx.table.lock().unwrap();
    // The original checkpoint is still waiting when the next child exits.
    let receipt = t.expect_deep_exit(pid);
    let task = t.reserve_scoped("other").unwrap();
    assert!(t.bind_scoped_child(&task, pid).is_err());
    assert!(!route_exit(&mut t, pid, libc::SIGKILL));
    assert!(!t.has_launches());
    let reused = begin(&mut t, pid, None);
    assert!(!route_exit(&mut t, pid, 17 << 8));
    drop(t);
    receipt.try_recv().unwrap();
    assert_eq!(
        ctx.table.lock().unwrap().finish_launch(reused),
        Some(17 << 8)
    );
}

// Reproduce reaper winning the race, then let a new child reuse the number
// before the failed starter handles its errno. No kernel PID wrap required.
#[test]
fn failed_exec_after_reaping_cannot_hide_a_reused_pids_writer() {
    let Fixture(dir, ctx) = &fixture();
    let old = ordinary_output(ctx, 1).unwrap().unwrap();
    let new = ordinary_output(ctx, 2).unwrap().unwrap();
    let pid = 903;
    let mut t = ctx.table.lock().unwrap();
    let failed = begin(&mut t, pid, Some(&old));
    assert!(!route_exit(&mut t, pid, 127 << 8));
    let reused = begin(&mut t, pid, Some(&new));
    assert_eq!(t.fail_launch(failed, &mut None), Some(127 << 8));
    assert!(t.has_launches());
    let early = t.finish_launch(reused);
    assert!(!t.has_launches());
    drop(t);
    drop(old);
    let mut t = ctx.table.lock().unwrap();
    let first = t.reserve_scoped("old-file").unwrap();
    t.register_scoped(row(&first, Some(File::open(dir.join("1.log")).unwrap())))
        .unwrap();
    let next = t.reserve_scoped("live-file").unwrap();
    assert_eq!(
        t.register_scoped(row(&next, Some(File::open(dir.join("2.log")).unwrap()))),
        Err(abi::EINVAL)
    );
    assert_eq!(early, None);
    assert!(!route_exit(&mut t, pid, 0));
    let last = t.reserve_scoped("released-file").unwrap();
    t.register_scoped(row(&last, Some(File::open(dir.join("2.log")).unwrap())))
        .unwrap();
}

#[test]
fn failed_exec_cannot_consume_a_reused_pids_early_exit() {
    let mut t = Table::new();
    let pid = 904;
    let failed = begin(&mut t, pid, None);
    assert!(!route_exit(&mut t, pid, 127 << 8));
    let reused = begin(&mut t, pid, None);
    assert!(!route_exit(&mut t, pid, 17 << 8));
    // Delay the first starter until both children have exited.
    assert_eq!(t.fail_launch(failed, &mut None), Some(127 << 8));
    assert_eq!(t.finish_launch(reused), Some(17 << 8));
    assert!(!t.has_launches());
}

#[path = "cleanup_tests.rs"]
mod cleanup_tests;

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn managed_exec_failure_leaves_only_the_daemon_child_for_reaping() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    // Isolate waitpid(-1) even if the outer test harness runs in parallel.
    let thread = std::thread::current();
    let case = thread.name().unwrap();
    if !std::env::args().any(|arg| arg == case) {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", case, "--ignored"])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let Fixture(dir, ctx) = &fixture();
    let ordinary = dir.join("ordinary");
    bundle(&ordinary);
    fs::create_dir(dir.join("templates")).unwrap();
    let mut status = 0;
    let error = crate::spawn::fork_exec(&ordinary.join("file"), &[], &[], None).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EACCES));
    assert_eq!(unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ECHILD)
    );
    let spec = AgentSpec {
        bundle_path: ordinary.to_str().unwrap().into(),
        ..Default::default()
    };
    assert!(matches!(
        handle(ctx, peer(0), Request::Spawn(spec)),
        Response::Err {
            code: abi::EINVAL,
            ..
        }
    ));
    let log = dir.join("1.log");
    {
        let mut t = ctx.table.lock().unwrap();
        assert!(t.has_launches());
        let task = t.reserve_scoped("before").unwrap();
        assert_eq!(
            t.register_scoped(row(&task, Some(File::open(&log).unwrap()))),
            Err(abi::EINVAL)
        );
    }
    let pid = unsafe { libc::waitpid(-1, &mut status, 0) };
    assert!(pid > 0);
    assert_eq!(status, 127 << 8);
    let mut t = ctx.table.lock().unwrap();
    assert!(!route_exit(&mut t, pid as u32, status));
    assert!(!t.has_launches());
    assert!(t.agents.is_empty());
    let task = t.reserve_scoped("after").unwrap();
    t.register_scoped(row(&task, Some(File::open(&log).unwrap())))
        .unwrap();
}
