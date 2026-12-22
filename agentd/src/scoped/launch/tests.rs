use super::*;
use std::time::Duration;

// Installed only in the forked, single-threaded test peer. Signal receipts
// use the test peer's pipe so the parent need not guess when to release it.
extern "C" fn interrupted(_: i32) {
    unsafe { libc::write(3, b"I".as_ptr().cast(), 1) };
}

const MARKER: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

#[derive(Clone, Copy)]
enum Response {
    Interrupt,
    JoinError,
    NoSetup,
    ExecError,
    EarlyExit,
    Wrong,
    Repeated,
    Valid,
}

struct Reap(i32);
impl Reap {
    fn status(&mut self) -> i32 {
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(self.0, &mut status, 0) }, self.0);
        self.0 = 0;
        assert!(libc::WIFEXITED(status));
        libc::WEXITSTATUS(status)
    }
}
impl Drop for Reap {
    fn drop(&mut self) {
        if self.0 > 0 {
            self.status();
        }
    }
}

// Real short-lived peer; never runs an executable, mounts or joins a cgroup.
fn peer(response: Response, timeout: u64) -> (Reap, Pending) {
    assert_eq!(
        std::env::var("RONGOS_TEST_SCOPED_CONTAINER").as_deref(),
        Ok("1")
    );
    assert!(std::path::Path::new("/.dockerenv").is_file());
    let deadline = Deadline::new(
        Instant::now() + Duration::from_millis(timeout),
        (0, u64::MAX),
        (0, u64::MAX),
    )
    .unwrap();
    let null = File::options()
        .read(true)
        .write(true)
        .open("/dev/null")
        .unwrap();
    let (mut pending, files) =
        channels(null.as_raw_fd(), null.as_raw_fd(), *MARKER, deadline).unwrap();
    let filter = filter().unwrap();
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe {
            if !child::descriptors(&files) || !child::drop_privileges(23001, 23002, &filter) {
                libc::_exit(90);
            }
            if libc::getuid() != 23001
                || libc::getgid() != 23002
                || libc::getgroups(0, std::ptr::null_mut()) != 0
                || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
                || libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) != 2
                || libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) != -1
            {
                libc::_exit(91);
            }
            if matches!(response, Response::Interrupt) {
                let mut action: libc::sigaction = std::mem::zeroed();
                action.sa_sigaction = interrupted as *const () as usize;
                if libc::sigaction(libc::SIGUSR1, &action, ptr::null_mut()) != 0 {
                    libc::_exit(92);
                }
            }
            if matches!(response, Response::JoinError) && !child::join(-1, 5) {
                libc::_exit(3);
            }
            if matches!(response, Response::NoSetup) {
                libc::_exit(2);
            }
            if !child::barrier(deadline) {
                libc::_exit(1);
            }
            if matches!(response, Response::ExecError) {
                libc::write(5, libc::ENOEXEC.to_ne_bytes().as_ptr().cast(), 4);
            }
            libc::close(5);
            if !matches!(response, Response::EarlyExit) {
                let msg = if matches!(response, Response::Wrong) {
                    &[b'f'; 32]
                } else {
                    MARKER
                };
                libc::write(3, msg.as_ptr().cast(), 32);
                if matches!(response, Response::Repeated) {
                    libc::write(3, msg.as_ptr().cast(), 32);
                }
            }
            libc::_exit(0);
        }
    }
    pending.pid = pid as u32;
    (Reap(pid), pending)
}

#[test]
#[ignore = "requires the opted-in disposable unprivileged Linux container"]
fn interrupted_poll_still_waits_for_release() {
    let (mut child, pending) = peer(Response::Interrupt, 2000);
    let (release, mut ready) = pending.wait_prepared().unwrap();
    assert_eq!(ready.deadline.readable(i32::MAX), Err(libc::EBADF));
    for _ in 0..2 {
        assert_eq!(unsafe { libc::kill(child.0, libc::SIGUSR1) }, 0);
        let mut ack = [0];
        assert_eq!(
            Ready::read(ready.deadline, &mut ready.message, &mut ack).unwrap(),
            1
        );
        assert_eq!(&ack, b"I");
    }
    release.send().unwrap();
    ready.receive().unwrap();
    assert_eq!(child.status(), 0);
}

#[test]
#[ignore = "requires the opted-in disposable unprivileged Linux container"]
fn closed_invalid_and_expired_gates_never_release() {
    for case in 0..3 {
        let (mut child, pending) = peer(Response::Valid, if case == 2 { 250 } else { 2000 });
        let (release, ready) = pending.wait_prepared().unwrap();
        assert_eq!(
            unsafe { libc::waitpid(child.0, std::ptr::null_mut(), libc::WNOHANG) },
            0
        );
        match case {
            0 => drop(release),
            1 => {
                assert_eq!(
                    unsafe {
                        libc::send(
                            release.gate.as_raw_fd(),
                            b"!".as_ptr().cast(),
                            1,
                            libc::MSG_NOSIGNAL,
                        )
                    },
                    1
                );
                drop(release);
            }
            _ => {
                assert_eq!(ready.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
                assert_eq!(child.status(), 1);
                assert!(release.send().is_err());
                continue;
            }
        }
        assert_eq!(child.status(), 1);
        assert!(ready.receive().is_err());
    }
}

#[test]
#[ignore = "requires the opted-in disposable unprivileged Linux container"]
fn only_one_matching_ready_after_exec_eof_counts() {
    let (mut child, pending) = peer(Response::JoinError, 2000);
    assert_eq!(
        pending.wait_prepared().err().unwrap().raw_os_error(),
        Some(libc::EBADF)
    );
    assert_eq!(child.status(), 3);
    let (mut child, pending) = peer(Response::NoSetup, 2000);
    assert!(pending.wait_prepared().is_err());
    assert_eq!(child.status(), 2);
    for response in [
        Response::ExecError,
        Response::EarlyExit,
        Response::Wrong,
        Response::Repeated,
        Response::Valid,
    ] {
        let (mut child, pending) = peer(response, 2000);
        let (release, ready) = pending.wait_prepared().unwrap();
        release.send().unwrap();
        let result = ready.receive();
        match response {
            Response::ExecError => {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::ENOEXEC))
            }
            Response::Valid => result.unwrap(),
            _ => assert!(result.is_err()),
        }
        assert_eq!(child.status(), 0);
    }
}

#[test]
#[ignore = "requires the opted-in disposable unprivileged Linux container"]
fn only_fresh_private_stage_and_exclusive_append_log() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let path = std::path::PathBuf::from(format!("/tmp/child-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
    let stage = File::open(&path).unwrap();
    let log_path = path.with_extension("log");
    let log = File::options()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(&log_path)
        .unwrap();
    check_files(&log, &stage).unwrap();
    assert!(check_files(&File::open(&log_path).unwrap(), &stage).is_err());
    fs::hard_link(&log_path, path.with_extension("other")).unwrap();
    assert!(check_files(&log, &stage).is_err());
    fs::remove_file(path.with_extension("other")).unwrap();
    fs::write(path.join("occupied"), b"x").unwrap();
    assert!(check_files(&log, &stage).is_err());
    fs::remove_dir_all(&path).unwrap();
    fs::remove_file(log_path).unwrap();
}
