//! One-shot, offline launch by the trusted probe manager. It supplies fresh,
//! exclusive resources, never client paths, and runs the sole server reaper.
use super::{check_files, inspect, prepare, require, Deadline};
use crate::{
    auth::PeerCred,
    scoped::{
        authority::Probe,
        identity::{Grant, ProcessIdentity},
        journal::{Input, Saved},
        owned::OwnedTask,
        template::resources::Preflight,
        transport::process::{self, Instance},
        wire::{Request, TaskRef, TaskState},
    },
    table::Table,
};
use std::{
    fs::File,
    io,
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

pub(super) struct Run<'a> {
    pub(super) table: &'a Mutex<Table>,
    pub(super) probe: &'a Arc<Probe>,
    pub(super) registration: &'a crate::scoped::recovery::Registration,
    pub(super) peer: &'a ProcessIdentity,
    pub(super) cred: PeerCred,
    pub(super) request: &'a Request,
    pub(super) pre: Preflight,
    pub(super) log: &'a File,
    pub(super) stage: &'a File,
    pub(super) dir: &'a Path,
    pub(super) deadline: Instant,
    #[cfg(test)]
    pub(super) stop: Stop,
    #[cfg(test)]
    pub(super) revoke: Option<&'a crate::scoped::authority::Authority>,
    /// Trusted offline launcher: stop after Started is durable and published.
    /// The leaf and the reap stay with the restarting daemon's restore.
    #[cfg(test)]
    pub(super) handoff: bool,
}

#[cfg(test)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Stop {
    None,
    Close,
    Join,
    Expire,
    Tamper,
    ServiceExit,
}

#[cfg(test)]
thread_local! {
    static CRASH_POINT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn set_crash_point(point: &'static str) {
    CRASH_POINT.set(Some(point));
}

#[cfg(test)]
fn crash_point(point: &str) {
    if CRASH_POINT.get() == Some(point) {
        // Only the dedicated guest daemon arms this thread. _exit drops all
        // parent fds. Before Bound the child has already closed inherited locks
        // and the write end of its release barrier via descriptors().
        unsafe { libc::_exit(86) }
    }
}

// Grace for exit accounting only. No extension of the execution budget.
const REAP_GRACE: Duration = Duration::from_secs(2);

fn terminate(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: the pidfd stays open, and SIGKILL requires no extra signal data.
    if unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(err);
        }
    }
    Ok(())
}

// Keep enforcing the original clocks during blocking journal syncs too. The
// watcher only observes the pinned child and never competes for wait status.
fn supervise<T>(
    fd: BorrowedFd<'_>,
    deadline: Deadline,
    launch: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    thread::scope(|scope| {
        let watch = thread::Builder::new().spawn_scoped(scope, move || {
            if let Err(errno) = deadline.readable(fd.as_raw_fd()) {
                terminate(fd)?;
                return Err(io::Error::from_raw_os_error(errno));
            }
            Ok::<_, io::Error>(())
        });
        let watch = match watch {
            Ok(watch) => watch,
            Err(err) => {
                terminate(fd)?;
                return Err(err);
            }
        };
        let result = launch();
        watch
            .join()
            .map_err(|_| io::Error::other("probe watcher failed"))??;
        result
    })
}

fn receipt(table: &Mutex<Table>, task: &TaskRef, pid: u32) -> io::Result<i32> {
    let until = Instant::now() + REAP_GRACE;
    loop {
        let status = table
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .take_scoped_exit(task, pid)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if let Some(status) = status {
            return Ok(status);
        }
        if Instant::now() >= until {
            return Err(io::ErrorKind::TimedOut.into());
        }
        thread::sleep(Duration::from_millis(2));
    }
}

// The query view can be briefly borrowed by an authenticated reader. Rebuild
// the row outside the table lock on contention, preserving the same log inode.
fn update_view(mut op: impl FnMut() -> io::Result<Result<(), u16>>) -> io::Result<()> {
    let until = Instant::now() + REAP_GRACE;
    loop {
        match op()? {
            Ok(()) => return Ok(()),
            Err(abi::EAGAIN) if Instant::now() < until => thread::sleep(Duration::from_millis(2)),
            Err(code) => return Err(io::Error::from_raw_os_error(i32::from(code))),
        }
    }
}

pub(super) fn run(
    input: Run<'_>,
    publish: impl FnOnce(Arc<Mutex<Saved>>) -> io::Result<()>,
) -> io::Result<()> {
    let Run {
        table,
        probe,
        registration,
        peer,
        cred,
        request,
        pre,
        log,
        stage,
        dir,
        deadline,
        #[cfg(test)]
        stop,
        #[cfg(test)]
        revoke,
        #[cfg(test)]
        handoff,
    } = input;
    let grant = probe.grant().clone();
    let service = Instance::open(&grant)?;
    let verify = |current: &Grant| {
        require(**current == *grant && current.service_instance == *peer && service.cred == cred)?;
        service.verify()
    };
    verify(&grant)?;
    check_files(log, stage)?;
    pre.recheck().map_err(|_| io::ErrorKind::PermissionDenied)?;
    let m = log.metadata()?;
    let lock = || table.lock().map_err(|_| io::ErrorKind::Other);
    let task = lock()?
        .reserve_probe(&pre.profile().argv[1], (m.dev(), m.ino()))
        .map_err(|_| io::ErrorKind::AlreadyExists)?;
    let reader = File::open(format!("/proc/self/fd/{}", log.as_raw_fd()))?;
    let rm = reader.metadata()?;
    require((rm.dev(), rm.ino()) == (m.dev(), m.ino()))?;
    let mut tx = probe.prepare_shared(
        Some(registration.clone()),
        Some(pre.recovery_group()?),
        Input {
            plan: pre.files().plan(),
            peer,
            cred,
            request,
            task: task.clone(),
            deadline,
            log,
            dir,
        },
        verify,
    )?;
    #[cfg(test)]
    crash_point("prepared");
    let mut publish = Some(publish);
    // A partially configured or unidentified leaf cannot prove clean rollback.
    let guard = pre.create_leaf()?;
    let mut forked = false;
    let mut reaped = None;
    let mut before_release = true;
    let mut started = None;
    let mut safe_to_remove = true;
    #[cfg(test)]
    let reached = std::cell::Cell::new(Stop::None);
    let result = (|| {
        let r = pre
            .bind_empty()
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        guard.verify(&r)?;
        let prepared = prepare(&r, log, stage, deadline)?;
        #[cfg(test)]
        let prepared = {
            let mut prepared = prepared;
            if stop == Stop::Join {
                prepared.fail_join();
            }
            prepared
        };
        let clocks = prepared.pending.release.deadline;
        let (pending, pinned, rejected) = {
            let mut t = lock()?;
            let pending = prepared.fork()?;
            safe_to_remove = false;
            forked = true;
            let pid = pending.pid();
            let pinned = process::pin(pid);
            let rejected = if pinned.is_err() || t.bind_scoped_child(&task, pid).is_err() {
                Some(t.reject_scoped_child(pid))
            } else {
                None
            };
            (pending, pinned, rejected)
        };
        if let Some(done) = rejected {
            drop(pending);
            if let Ok(fd) = &pinned {
                let _ = terminate(fd.as_fd());
            }
            done.recv_timeout(REAP_GRACE)
                .map_err(|_| io::ErrorKind::TimedOut)?;
            safe_to_remove = true;
            return Err(pinned
                .err()
                .unwrap_or_else(|| io::ErrorKind::InvalidData.into()));
        }
        let fd = pinned?;
        let pid = pending.pid();
        let launch = || {
            let prepared = pending.wait_prepared();
            #[cfg(test)]
            if stop == Stop::Join {
                assert_eq!(
                    prepared.as_ref().err().and_then(io::Error::raw_os_error),
                    Some(libc::EBADF)
                );
                reached.set(Stop::Join);
            }
            let (release, ready) = prepared?;
            let fds = release.fds();
            let inspect = || inspect::child(pid, fd.as_fd(), &r, fds, log, stage);
            let child = inspect()?;
            tx.bind(child.clone())?;
            #[cfg(test)]
            crash_point("bound");
            #[cfg(test)]
            if let Some(authority) = revoke {
                authority.revoke(&grant.principal, grant.epoch)?;
                assert!(authority.current()?.is_empty());
            }
            #[cfg(test)]
            match stop {
                Stop::Close => {
                    drop(release);
                    reached.set(Stop::Close);
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                Stop::Expire => {
                    thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    assert!(Instant::now() >= deadline);
                    reached.set(Stop::Expire);
                }
                Stop::Tamper => {
                    use std::io::Write;
                    let leaf = File::from(r.leaf().try_clone_to_owned()?);
                    let mut limit = crate::cgroup::open_beneath(&leaf, "pids.max", libc::O_WRONLY)?;
                    assert_eq!(limit.write(b"2")?, 1);
                    assert!(r.member(pid).is_err());
                }
                _ => (),
            }
            before_release = false;
            let released = tx.release(
                |g, bound| {
                    let actual = inspect();
                    #[cfg(test)]
                    if stop == Stop::Tamper {
                        assert!(actual.is_err());
                        reached.set(Stop::Tamper);
                    }
                    require(actual? == *bound)?;
                    verify(g)
                },
                || {
                    #[cfg(test)]
                    if stop == Stop::ServiceExit {
                        let service_fd = service.pidfd_for_test();
                        terminate(service_fd)?;
                        clocks
                            .readable(service_fd.as_raw_fd())
                            .map_err(io::Error::from_raw_os_error)?;
                        reached.set(Stop::ServiceExit);
                    }
                    // Durable state was re-read since verify(g). Poll the original
                    // service pidfd once more immediately before the timed send.
                    service.alive()?;
                    #[cfg(test)]
                    crash_point("launching");
                    release.send()
                },
            )?;
            let saved = Arc::new(Mutex::new(released.confirm_saved(|| {
                ready.receive()?;
                #[cfg(test)]
                crash_point("ready");
                Ok((task.clone(), child))
            })?));
            #[cfg(test)]
            crash_point("started");
            // Even a failed publication must retain the durable Started for exit accounting.
            started = Some(Arc::clone(&saved));
            let plan = r.preflight().files().plan();
            update_view(|| {
                let row = OwnedTask::new(
                    &grant,
                    task.clone(),
                    TaskState::Running,
                    plan.approval.template_id.clone(),
                    plan.limits.clone(),
                    Some(reader.try_clone()?),
                    plan.now_ms,
                )
                .map_err(|_| io::ErrorKind::InvalidData)?;
                Ok(lock()?.publish_probe(row, pid))
            })?;
            publish.take().ok_or(io::ErrorKind::InvalidData)?(saved)
        };
        // The trusted offline launcher never watches the worker: the leaf,
        // the reap and the deadline watch stay with the restarting daemon.
        #[cfg(test)]
        let outcome = if handoff { launch() } else { supervise(fd.as_fd(), clocks, launch) };
        #[cfg(not(test))]
        let outcome = supervise(fd.as_fd(), clocks, launch);
        #[cfg(test)]
        if handoff {
            return outcome;
        }
        let status = receipt(table, &task, pid)?;
        safe_to_remove = true;
        #[cfg(test)]
        if stop == Stop::Close {
            // A watchdog kill must not satisfy the closed-gate test.
            assert!(libc::WIFEXITED(status));
            assert_eq!(libc::WEXITSTATUS(status), 125);
            assert!(Instant::now() < deadline);
        }
        reaped = Some((pid, status));
        outcome
    })();
    #[cfg(test)]
    if handoff {
        return result;
    }
    #[cfg(test)]
    assert_eq!(reached.get(), stop);
    if !safe_to_remove {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if let (Some(saved), Some((pid, status))) = (started, reaped) {
        // Serialize replay across both commits. Even lock or receipt failures
        // cannot discharge the parent's responsibility to remove the empty leaf.
        let receipt = saved
            .lock()
            .map_err(|_| io::Error::from(io::ErrorKind::Other))
            .and_then(|mut saved| {
                saved.save_wait_status(status)?;
                #[cfg(test)]
                crash_point("reaped");
                Ok(saved)
            });
        guard.cleanup()?;
        receipt?.exited(status)?;
        return update_view(|| Ok(lock()?.finish_probe(&task, pid)));
    }
    guard.cleanup()?;
    lock()?
        .retire_scoped(&task)
        .map_err(|_| io::ErrorKind::Other)?;
    if before_release && (!forked || reaped.is_some_and(|(_, status)| status == 125 << 8)) {
        let failed = tx.failed(abi::EIO, reaped.map(|(_, status)| status))?;
        return publish.take().ok_or(io::ErrorKind::InvalidData)?(Arc::new(Mutex::new(failed)));
    }
    // Never convert a missing receipt, an ambiguous send or a failed journal
    // commit into a definite failure. The reservation remains fenced.
    result.and(Err(io::ErrorKind::InvalidData.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_point_is_local_to_the_armed_test_thread() {
        set_crash_point("bound");
        thread::spawn(|| assert_eq!(CRASH_POINT.get(), None))
            .join()
            .unwrap();
        crash_point("prepared");
        assert_eq!(CRASH_POINT.take(), Some("bound"));
    }

    #[test]
    fn private_log_conflicts_with_ordinary_and_other_probe_writers() {
        let mut table = Table::new();
        let id = (7, 19);
        assert!(table.prepare_output(1, 45, id));
        assert!(table.reserve_probe("first", id).is_err());
        table.cancel_output(45);
        let task = table.reserve_probe("second", id).unwrap();
        assert!(!table.ordinary_log(999, id));
        assert!(!table.prepare_output(999, 45, id));
        assert!(table.reserve_probe("third", id).is_err());
        assert!(table.reserve_scoped(&task.instance_id).is_err());
        assert!(table.runtime_snapshot().entries.is_empty());
    }

    #[test]
    fn pid_collision_reaps_failed_fork_without_overwriting_previous_exit() {
        let mut table = Table::new();
        let old = table.reserve_scoped("old").unwrap();
        let new = table.reserve_scoped("new").unwrap();
        table.bind_scoped_child(&old, 42).unwrap();
        assert!(table.record_scoped_exit(42, 17));
        assert!(table.bind_scoped_child(&new, 42).is_err());
        let receipt = table.reject_scoped_child(42);
        assert!(!table.record_scoped_exit(43, 0));
        assert!(receipt.try_recv().is_err());
        assert!(table.record_scoped_exit(42, 23));
        assert_eq!(receipt.try_recv(), Ok(()));
        assert!(!table.record_scoped_exit(42, 24));
        assert_eq!(table.take_scoped_exit(&old, 42), Ok(Some(17)));
        assert_eq!(table.take_scoped_exit(&old, 42), Ok(None));
        assert!(table.take_scoped_exit(&new, 42).is_err());
    }
}
