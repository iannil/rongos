//! Positive list for the static Rust/musl fixture, not the ordinary worker ABI.
use crate::sandbox::{SockFilter, SockFprog};
use std::io;

pub(super) struct Filter {
    _code: Vec<SockFilter>,
    pub prog: SockFprog,
}

pub(super) fn filter() -> io::Result<Filter> {
    use libc::*;
    let arch = match std::env::consts::ARCH {
        "aarch64" => 0xc00000b7,
        "x86_64" => 0xc000003e,
        _ => return Err(io::ErrorKind::Unsupported.into()),
    };
    let load = |k| SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k,
    };
    let eq = |k, jt, jf| SockFilter {
        code: 0x15,
        jt,
        jf,
        k,
    };
    let ret = |k| SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k,
    };
    let deny = ret(SECCOMP_RET_ERRNO | EPERM as u32);
    let allow = ret(SECCOMP_RET_ALLOW);
    // seccomp_data: nr @0, arch @4, args[0..] @16 (little endian).
    // No open/dup/recvmsg: fd 4 cannot be recreated after close-on-exec.
    let mut code = vec![
        load(4),
        eq(arch, 1, 0),
        deny,
        load(0),
        eq(SYS_execveat as u32, 0, 6),
        load(16),
        eq(4, 0, 3),
        load(48),
        eq(AT_EMPTY_PATH as u32, 0, 1),
        allow,
        deny,
        eq(SYS_prctl as u32, 0, 5),
        load(16),
        eq(PR_GET_NO_NEW_PRIVS as u32, 2, 0),
        eq(PR_GET_SECCOMP as u32, 1, 0),
        deny,
        allow,
    ];
    for nr in [
        SYS_read,
        SYS_write,
        SYS_writev,
        SYS_close,
        SYS_ppoll,
        SYS_fstat,
        SYS_getuid,
        SYS_getgid,
        SYS_geteuid,
        SYS_getegid,
        SYS_getresuid,
        SYS_getresgid,
        SYS_getgroups,
        SYS_getpid,
        SYS_gettid,
        SYS_clock_gettime,
        SYS_nanosleep,
        SYS_clock_nanosleep,
        SYS_brk,
        SYS_mmap,
        SYS_munmap,
        SYS_mprotect,
        SYS_madvise,
        SYS_futex,
        SYS_set_tid_address,
        SYS_set_robust_list,
        SYS_getrandom,
        SYS_sched_getaffinity,
        SYS_rt_sigaction,
        SYS_rt_sigprocmask,
        SYS_rt_sigreturn,
        SYS_sigaltstack,
        SYS_exit,
        SYS_exit_group,
        #[cfg(target_arch = "x86_64")]
        SYS_arch_prctl,
        #[cfg(target_arch = "x86_64")]
        SYS_poll,
    ] {
        code.extend([eq(nr as u32, 0, 1), allow]);
    }
    code.push(deny);
    let prog = SockFprog {
        len: code.len() as u16,
        filter: code.as_ptr(),
    };
    Ok(Filter { _code: code, prog })
}
