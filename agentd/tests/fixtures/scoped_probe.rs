//! Test input only. The launcher supplies a system marker and bounded duration.
use std::{env, process::ExitCode, thread, time::Duration};

extern "C" {
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn getgroups(size: i32, groups: *mut u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (Some(marker), Some(ms), None) = (args.next(), args.next(), args.next()) else {
        return ExitCode::FAILURE;
    };
    let (Some(marker), Some(ms)) = (marker.to_str(), ms.to_str()) else {
        return ExitCode::FAILURE;
    };
    let Ok(run_ms) = ms.parse::<u64>() else {
        return ExitCode::FAILURE;
    };
    if marker.len() != 32
        || !marker
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || run_ms == 0
        || ms != run_ms.to_string()
    {
        return ExitCode::FAILURE;
    }
    // Linux PR_GET_NO_NEW_PRIVS and PR_GET_SECCOMP. No procfs or host paths needed.
    let (uid, gid, groups, nnp, seccomp) = unsafe {
        (
            geteuid(),
            getegid(),
            getgroups(0, std::ptr::null_mut()),
            prctl(39, 0usize, 0usize, 0usize, 0usize),
            prctl(21, 0usize, 0usize, 0usize, 0usize),
        )
    };
    if uid == 0 || gid == 0 || groups != 0 || nnp != 1 || seccomp != 2 {
        return ExitCode::FAILURE;
    }
    println!(
        "marker={marker} uid={uid} gid={gid} groups={groups} no_new_privs={nnp} seccomp={seccomp}"
    );
    thread::sleep(Duration::from_millis(run_ms));
    ExitCode::SUCCESS
}
