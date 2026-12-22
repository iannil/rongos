//! Test input only. The launcher supplies a system marker and bounded duration.
use std::{env, process::ExitCode, thread, time::Duration};

extern "C" {
    fn getresuid(real: *mut u32, effective: *mut u32, saved: *mut u32) -> i32;
    fn getresgid(real: *mut u32, effective: *mut u32, saved: *mut u32) -> i32;
    fn write(fd: i32, buf: *const std::ffi::c_void, len: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn getgroups(size: i32, groups: *mut u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
}

fn main() -> ExitCode {
    let mut args = env::args_os();
    if args.next().as_deref() != Some(std::ffi::OsStr::new("scoped-probe"))
        || env::vars_os().next().is_some()
    {
        return ExitCode::FAILURE;
    }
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
    let (mut uid, mut gid, mut real, mut saved) = (0, 0, 0, 0);
    let (groups, nnp, seccomp) = unsafe {
        if getresuid(&mut real, &mut uid, &mut saved) != 0
            || real != uid
            || saved != uid
            || getresgid(&mut real, &mut gid, &mut saved) != 0
            || real != gid
            || saved != gid
        {
            return ExitCode::FAILURE;
        }
        (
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
    // One atomic, instance-bound confirmation on the dedicated inherited pipe.
    let n = unsafe { write(3, marker.as_ptr().cast(), marker.len()) };
    if unsafe { close(3) } != 0 || n != 32 {
        return ExitCode::FAILURE;
    }
    thread::sleep(Duration::from_millis(run_ms));
    ExitCode::SUCCESS
}
