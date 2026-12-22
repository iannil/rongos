use super::*;
use crate::server::route_exit;

// Model directory ownership only. No controllers, quota files or host cgroups.
fn cleanup_fixture() -> Fixture {
    let mut f = fixture();
    Arc::get_mut(&mut f.1).unwrap().cgroup_enabled = true;
    cgroup::TEST_ROOT.set(Some(f.0.clone()));
    fs::create_dir(f.0.join("templates")).unwrap();
    bundle(&f.0.join("ordinary"));
    f
}

fn deep_request(ctx: &Ctx, aid: Aid, bundle_path: String, args: Vec<String>) -> Request {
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
    ctx.table
        .lock()
        .unwrap()
        .adopt_suspended(vec![(aid, entry)]);
    Request::Resume { aid }
}

#[test]
fn failed_launch_cleanup_preserves_borrowed_deep_directory_before_fork() {
    let Fixture(dir, ctx) = &cleanup_fixture();
    for aid in [1, 2] {
        let path = dir.join(aid.to_string());
        let bundle = dir.join("ordinary").to_str().unwrap().to_owned();
        let req = deep_request(ctx, aid, bundle, vec!["\0".into()]);
        if aid == 2 {
            fs::create_dir(&path).unwrap();
            ctx.table.lock().unwrap().get_mut(aid).unwrap().cgroup = Some(path.clone());
        }
        let response = handle(ctx, peer(0), req);
        assert!(
            matches!(&response, Response::Err { message, .. } if message.contains("NUL")),
            "{response:?}"
        );
        assert!(!ctx.table.lock().unwrap().has_launches());
        assert_eq!(
            path.is_dir(),
            aid == 2,
            "only retire a newly created directory"
        );
    }
}

// Isolate the daemon's waitpid(-1) from other tests. WNOWAIT observes the real
// failure without consuming it. Only reap_one may collect this child.
fn isolated_child() -> bool {
    let thread = std::thread::current();
    let case = thread.name().unwrap();
    if !std::env::args().any(|arg| arg == case)
        || std::env::var("RONGOS_GATEWAY_SOCK").as_deref() != Ok("")
    {
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", case, "--include-ignored"])
            .env("RONGOS_GATEWAY_SOCK", "")
            .status()
            .unwrap()
            .success());
        return false;
    }
    true
}

fn collect_failure(ctx: &Ctx) -> cgroup::Prepared {
    let mut info = unsafe { std::mem::zeroed() };
    let flags = libc::WEXITED | libc::WNOWAIT;
    assert_eq!(unsafe { libc::waitid(libc::P_ALL, 0, &mut info, flags) }, 0);
    assert_eq!(unsafe { info.si_status() }, 127);
    let Some(ExitAction::Cleanup(group)) = reap_one(ctx) else {
        panic!("missing cleanup");
    };
    assert!(!ctx.table.try_lock().unwrap().has_launches());
    group
}

#[test]
fn failed_launch_cleanup_waits_for_daemon_reap() {
    if !isolated_child() {
        return;
    }
    for resume in [true, false] {
        let Fixture(dir, ctx) = &cleanup_fixture();
        let bundle_path = dir.join("ordinary").to_str().unwrap().to_owned();
        let req = if resume {
            deep_request(ctx, 1, bundle_path, vec![])
        } else {
            Request::Spawn(AgentSpec {
                bundle_path,
                ..Default::default()
            })
        };
        let response = handle(ctx, peer(0), req);
        let path = dir.join("1");
        assert!(matches!(
            response,
            Response::Err {
                code: abi::EINVAL,
                ..
            }
        ));
        assert!(
            path.is_dir(),
            "directory retired before daemon reap (resume={resume})"
        );
        assert!(ctx.table.lock().unwrap().has_launches());
        if resume {
            let retry = handle(ctx, peer(0), Request::Resume { aid: 1 });
            assert!(matches!(&retry, Response::Err { message, .. } if message.contains("cgroup")));
        }
        let group = collect_failure(ctx);
        assert!(
            path.is_dir(),
            "cleanup must be handed out of the table lock"
        );
        drop(group);
        assert!(!path.exists(), "failed launch leaked its directory");
        assert!(reap_one(ctx).is_none());
        if resume {
            let t = ctx.table.lock().unwrap();
            assert_eq!(
                t.get(1).unwrap().state,
                AgentState::Suspended { deep: true }
            );
        }
    }
}

// Use the actual DEEP kill transition without its external checkpoint and gateway I/O.
fn borrowed_failure() -> Fixture {
    let f = cleanup_fixture();
    let Fixture(dir, ctx) = &f;
    let path = dir.join("1");
    fs::create_dir(&path).unwrap();
    let req = deep_request(
        ctx,
        1,
        dir.join("ordinary").to_str().unwrap().into(),
        vec![],
    );
    ctx.table.lock().unwrap().get_mut(1).unwrap().cgroup = Some(path);
    let result = handle(ctx, peer(0), req);
    assert!(matches!(
        result,
        Response::Err {
            code: abi::EINVAL,
            ..
        }
    ));
    assert!(ctx.table.lock().unwrap().has_launches());
    f
}

fn consume_deep(ctx: &Arc<Ctx>, expire: bool) {
    assert!(terminate(ctx, 1, ExitReason::Other));
    if expire {
        reap_expired(ctx, std::time::Instant::now() + crate::table::ZOMBIE_GRACE);
    } else {
        assert!(matches!(
            handle(ctx, peer(0), Request::Wait { aid: 1 }),
            Response::Status(_)
        ));
    }
    assert!(ctx.table.lock().unwrap().get(1).is_none());
}

fn check_borrowed_before_reap(expire: bool) {
    if !isolated_child() {
        return;
    }
    let Fixture(dir, ctx) = &borrowed_failure();
    let path = dir.join("1");
    consume_deep(ctx, expire);
    let kept = path.is_dir();
    let group = collect_failure(ctx);
    assert!(kept, "borrowed directory deleted before daemon reap");
    assert!(path.is_dir());
    drop(group);
    assert!(
        !path.exists(),
        "last owner did not retire borrowed directory"
    );
}

#[test]
fn borrowed_wait_before_reap() {
    check_borrowed_before_reap(false);
}

#[test]
fn borrowed_expiry_before_reap() {
    check_borrowed_before_reap(true);
}

#[test]
fn borrowed_replacement_survives_both_orders() {
    if !isolated_child() {
        return;
    }
    for expire in [false, true] {
        for reap_first in [true, false] {
            let Fixture(dir, ctx) = &borrowed_failure();
            let path = dir.join("1");
            if reap_first {
                drop(collect_failure(ctx));
            }
            fs::rename(&path, dir.join("original")).unwrap();
            fs::create_dir(&path).unwrap();
            consume_deep(ctx, expire);
            if !reap_first {
                drop(collect_failure(ctx));
            }
            assert!(
                path.is_dir(),
                "replacement deleted, reap_first={reap_first}, expire={expire}"
            );
            assert!(dir.join("original").is_dir());
        }
    }
}

#[test]
fn borrowed_request_delayed_before_open_cannot_reclaim_a_replacement() {
    for replace in [false, true] {
        let Fixture(dir, ctx) = &cleanup_fixture();
        let path = dir.join("1");
        fs::create_dir(&path).unwrap();
        let _ = deep_request(
            ctx,
            1,
            dir.join("ordinary").to_str().unwrap().into(),
            vec![],
        );
        let pending = {
            let mut t = ctx.table.lock().unwrap();
            t.get_mut(1).unwrap().cgroup = Some(path.clone());
            t.borrow_deep_group(1).unwrap()
        };
        consume_deep(ctx, false);
        if replace {
            fs::rename(&path, dir.join("original")).unwrap();
            fs::create_dir(&path).unwrap();
        }
        assert!(cgroup::prepare_with_owner(1, &Default::default(), true, pending).is_err());
        assert_eq!(path.is_dir(), replace);
        assert!(ctx.table.lock().unwrap().borrow_deep_group(1).is_err());
    }
}

#[test]
fn borrowed_late_retry_cannot_adopt_replaced_path() {
    if !isolated_child() {
        return;
    }
    let Fixture(dir, ctx) = &borrowed_failure();
    drop(collect_failure(ctx));
    let path = dir.join("1");
    fs::rename(&path, dir.join("original")).unwrap();
    fs::create_dir(&path).unwrap();
    let result = handle(ctx, peer(0), Request::Resume { aid: 1 });
    assert!(matches!(
        result,
        Response::Err {
            code: abi::EINVAL,
            ..
        }
    ));
    let launched = ctx.table.lock().unwrap().has_launches();
    if launched {
        drop(collect_failure(ctx));
    }
    assert!(!launched, "retry borrowed a replacement");
    consume_deep(ctx, false);
    assert!(path.is_dir());
}

#[test]
fn borrowed_reap_first_keeps_live_owner_and_allows_retry() {
    if !isolated_child() {
        return;
    }
    for expire in [false, true] {
        let Fixture(dir, ctx) = &borrowed_failure();
        let path = dir.join("1");
        drop(collect_failure(ctx));
        assert!(path.is_dir());
        let result = handle(ctx, peer(0), Request::Resume { aid: 1 });
        assert!(matches!(
            result,
            Response::Err {
                code: abi::EINVAL,
                ..
            }
        ));
        assert!(ctx.table.lock().unwrap().has_launches());
        drop(collect_failure(ctx));
        assert!(path.is_dir());
        consume_deep(ctx, expire);
        assert!(!path.exists());
    }
}

// Like daemon startup, begin with only the persisted DEEP entry. Never supply
// Agent.cgroup from the fixture: its identity must come from recovery.
fn restarted(f: &Fixture) -> Request {
    let req = deep_request(
        &f.1,
        1,
        f.0.join("ordinary").to_str().unwrap().into(),
        vec![],
    );
    restore_deep_groups(&f.1, [1].into_iter(), &RuntimeSnapshot::default());
    req
}

#[test]
fn restarted_errno_retires_only_after_both_consumers() {
    if !isolated_child() {
        return;
    }
    for existed in [true, false] {
        for expire in [false, true] {
            for reap_first in [false, true] {
                let f = cleanup_fixture();
                let path = f.0.join("1");
                if existed {
                    fs::create_dir(&path).unwrap();
                }
                let ctx = &f.1;
                let request = restarted(&f);
                for _ in 0..=usize::from(reap_first) {
                    let result = handle(ctx, peer(0), request.clone());
                    assert!(
                        matches!(result, Response::Err { message, .. } if message.contains("启动失败"))
                    );
                    assert!(path.is_dir());
                    if reap_first {
                        drop(collect_failure(ctx));
                        assert_eq!(path.is_dir(), existed);
                    }
                }
                consume_deep(ctx, expire);
                if !reap_first {
                    assert!(path.is_dir());
                    drop(collect_failure(ctx));
                }
                assert!(
                    !path.exists(),
                    "leaked after expire={expire}, reap_first={reap_first}"
                );
            }
        }
    }
}

#[test]
fn restarted_without_resume_only_retires_original() {
    for replace in [false, true] {
        let f = cleanup_fixture();
        let path = f.0.join("1");
        fs::create_dir(&path).unwrap();
        let _ = restarted(&f);
        if replace {
            fs::rename(&path, f.0.join("old")).unwrap();
            fs::create_dir(&path).unwrap();
        }
        consume_deep(&f.1, false);
        assert_eq!(path.is_dir(), replace);
    }
}

#[test]
fn restarted_runtime_alias_cannot_destroy_a_deep_directory() {
    let f = cleanup_fixture();
    let path = f.0.join("1");
    fs::create_dir(&path).unwrap();
    let req = deep_request(
        &f.1,
        1,
        f.0.join("ordinary").to_str().unwrap().into(),
        vec!["\0".into()],
    );
    let mut alias = live(2, 123);
    alias.cgroup = Some(path.to_string_lossy().into_owned());
    let snapshot = RuntimeSnapshot {
        next_aid: 3,
        entries: vec![alias],
    };
    restore_deep_groups(&f.1, [1].into_iter(), &snapshot);
    let (_, dead) = f.1.table.lock().unwrap().adopt_live(snapshot, |_| false);
    assert!(dead.is_empty(), "stale alias scheduled DEEP for deletion");
    assert!(
        matches!(handle(&f.1, peer(0), req), Response::Err { message, .. } if message.contains("cgroup"))
    );
    consume_deep(&f.1, false);
    assert!(path.is_dir());
}

fn assert_rejected_before_fork(f: &Fixture, req: Request, kind: &str) {
    // A pre-fork sentinel makes a mistaken borrow visible without starting a child.
    let mut t = f.1.table.lock().unwrap();
    t.get_mut(1).unwrap().args.push("\0".into());
    drop(t);
    let result = handle(&f.1, peer(0), req);
    assert!(
        matches!(&result, Response::Err { message, .. } if message.contains("cgroup")),
        "{kind} {result:?}"
    );
}

#[test]
fn restarted_rejects_a_linked_management_parent_even_if_leaf_missing() {
    let f = cleanup_fixture();
    let alias = f.0.join("alias");
    symlink(f.0.join("templates"), &alias).unwrap();
    cgroup::TEST_ROOT.set(Some(alias));
    let req = restarted(&f);
    assert_rejected_before_fork(&f, req, "parent");
    assert!(!f.0.join("templates/1").exists());
}

#[test]
fn restarted_rejects_unowned_directories_before_fork() {
    for kind in ["late", "replaced", "busy", "link", "writable"] {
        let f = cleanup_fixture();
        let path = f.0.join("1");
        match kind {
            "late" => (),
            "link" => symlink(f.0.join("templates"), &path).unwrap(),
            "busy" => fs::create_dir_all(path.join("subgroup")).unwrap(),
            "writable" => {
                use std::os::unix::fs::PermissionsExt;
                fs::create_dir(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o777)).unwrap();
            }
            _ => fs::create_dir(&path).unwrap(),
        }
        let req = restarted(&f);
        if kind == "replaced" {
            fs::rename(&path, f.0.join("old")).unwrap();
        }
        if matches!(kind, "late" | "replaced") {
            fs::create_dir(&path).unwrap();
        }
        assert_rejected_before_fork(&f, req, kind);
        consume_deep(&f.1, true);
        assert!(path.is_dir(), "{kind}");
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "isolated Linux container only"]
fn restarted_resume_commits_and_wait_retires() {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(Path::new("/.dockerenv").exists());
    if !isolated_child() {
        return;
    }
    for exists in [true, false] {
        let f = cleanup_fixture();
        let path = f.0.join("1");
        if exists {
            fs::create_dir(&path).unwrap();
        }
        fs::copy("/bin/true", f.0.join("ordinary/file")).unwrap();
        assert_eq!(handle(&f.1, peer(0), restarted(&f)), Response::Ok);
        assert!(path.is_dir());
        let mut info = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::waitid(libc::P_ALL, 0, &mut info, libc::WEXITED | libc::WNOWAIT) },
            0
        );
        assert_eq!(unsafe { info.si_status() }, 0);
        assert!(matches!(reap_one(&f.1), Some(ExitAction::Publish)));
        assert!(matches!(
            handle(&f.1, peer(0), Request::Wait { aid: 1 }),
            Response::Status(_)
        ));
        assert!(!path.exists());
    }
}

#[test]
fn failed_launch_cleanup_late_errno_uses_its_receipt_after_pid_reuse() {
    let Fixture(dir, ctx) = &cleanup_fixture();
    let mut old = Some(cgroup::prepare(1, &Default::default(), false).unwrap());
    let mut new = cgroup::prepare(2, &Default::default(), false).unwrap();
    let mut t = ctx.table.lock().unwrap();
    let first = begin(&mut t, 905, None);
    assert!(matches!(
        route_exit(&mut t, 905, 127 << 8),
        ExitAction::Consumed
    ));
    let second = begin(&mut t, 905, None);
    assert_eq!(t.fail_launch(first, &mut old), Some(127 << 8));
    drop(t);
    assert!(dir.join("1").is_dir());
    drop(old);
    assert!(!dir.join("1").exists());
    assert!(dir.join("2").is_dir());
    let mut t = ctx.table.lock().unwrap();
    assert!(matches!(
        route_exit(&mut t, 905, 17 << 8),
        ExitAction::Consumed
    ));
    assert_eq!(t.finish_launch(second), Some(17 << 8));
    new.commit();
    drop(t);
    drop(new);
    assert!(dir.join("2").is_dir());
}

#[test]
fn failed_launch_cleanup_leaves_a_replacement_for_the_next_resume() {
    let Fixture(dir, ctx) = &cleanup_fixture();
    let mut first = Some(cgroup::prepare(1, &Default::default(), true).unwrap());
    let mut t = ctx.table.lock().unwrap();
    let child = begin(&mut t, 906, None);
    assert_eq!(t.fail_launch(child, &mut first), None);
    assert!(matches!(route_exit(&mut t, 907, 0), ExitAction::Consumed));
    drop(t);
    let path = dir.join("1");
    fs::rename(&path, dir.join("original")).unwrap();
    fs::create_dir(&path).unwrap();
    // Replacing the directory must not reopen the same aid for a concurrent attempt.
    assert!(cgroup::prepare(1, &Default::default(), true).is_err());
    let action = route_exit(&mut ctx.table.lock().unwrap(), 906, 127 << 8);
    assert!(matches!(action, ExitAction::Cleanup(_)));
    drop(action);
    assert!(path.is_dir());
    assert!(dir.join("original").is_dir());
    let mut retry = cgroup::prepare(1, &Default::default(), true).unwrap();
    assert_eq!(retry.commit(), path);
}

#[test]
fn failed_launch_cleanup_never_claims_a_foreign_or_nonempty_directory() {
    let Fixture(dir, _) = &cleanup_fixture();
    let existing = dir.join("1");
    fs::create_dir(&existing).unwrap();
    assert!(cgroup::prepare(1, &Default::default(), false).is_err());
    assert!(existing.is_dir());
    symlink(&existing, dir.join("2")).unwrap();
    assert!(cgroup::prepare(2, &Default::default(), true).is_err());
    assert!(dir.join("2").is_symlink());
    let group = cgroup::prepare(3, &Default::default(), false).unwrap();
    let keep = group.path().join("keep");
    fs::create_dir(&keep).unwrap();
    drop(group);
    assert!(keep.is_dir());
}
