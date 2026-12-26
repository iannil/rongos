//! 受控 spawn:fork + execveat(AT_EMPTY_PATH)。
//! ① 入口以 O_RDONLY|O_CLOEXEC 打开并持 fd 至 exec——校验过的就是被执行的文件(TOCTOU 收口,
//!    终审 triage #14 (3);亦是未来内核路径解析 syscall 的用户态预演);
//! ② cgroup.procs 在 exec 前写入——子进程从第一条指令起就受配额约束,关闭 M1 附录 B
//!    声明的"spawn→attach 微秒不受限"窗口;
//! ③ exec 失败经 CLOEXEC 管道回传 errno,父进程转 EINVAL(不留半成品,spec §10);
//! ④ execveat 走 raw syscall(libc 0.2.191 musl target 无 execveat 包装);Apple Rosetta
//!    (OrbStack 翻译层)不实现 fork 后的 AT_EMPTY_PATH(伪 ENOENT),此时回退
//!    /proc/self/fd/<fd> 路径的 execveat——仍按已打开文件重开,fd 锚定与 TOCTOU 语义不降;
//!    真实 rongos 内核 AT_EMPTY_PATH 原生可用,不走回退分支。
//!
//! 纪律:fork 与 exec 之间只做 async-signal-safe 调用(open/write/close/syscall/
//! getpid/_exit);argv/envp/路径 CString 全部预构建于 fork 之前;子进程内不做任何
//! 分配(pid 十进制手写进栈缓冲)。

use crate::table::{Launch, Table};
use std::ffi::{CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub fn fork_exec(
    entry: &Path,
    args: &[String],
    env: &[(&str, String)],
    cgroup_procs: Option<&Path>,
) -> io::Result<u32> {
    fork_exec_with_options(entry, args, env, cgroup_procs, &crate::sandbox::SandboxPolicy::disabled(), None, &[])
}

pub fn fork_exec_sandboxed(
    entry: &Path,
    args: &[String],
    env: &[(&str, String)],
    cgroup_procs: Option<&Path>,
    sandbox: &crate::sandbox::SandboxPolicy,
) -> io::Result<u32> {
    fork_exec_with_options(entry, args, env, cgroup_procs, sandbox, None, &[])
}

/// M10+A1:支持可选 per-agent 日志文件重定向与预校验只读挂载列表
pub fn fork_exec_with_options(
    entry: &Path,
    args: &[String],
    env: &[(&str, String)],
    cgroup_procs: Option<&Path>,
    sandbox: &crate::sandbox::SandboxPolicy,
    log_path: Option<&Path>,
    ro_mounts: &[crate::sandbox::PreparedMount],
) -> io::Result<u32> {
    fork_exec_named(entry, entry, args, env, sandbox, log_path.map(LogTarget::Path), ro_mounts, LaunchMode::Standalone(cgroup_procs))
        .map(|child| child.pid)
}

pub(crate) enum LogTarget<'a> {
    Path(&'a Path), // 保留公开 fork_exec_with_options 的原调用契约
    Pinned(&'a std::fs::File),
}

pub(crate) enum LaunchMode<'a> {
    Standalone(Option<&'a Path>),
    Managed(&'a std::sync::Mutex<Table>, &'a mut Option<crate::cgroup::Prepared>),
}

unsafe fn report_denied(pipe: i32) -> ! {
    let e = libc::EPERM as u8;
    libc::write(pipe, (&e as *const u8).cast(), 1);
    libc::_exit(127);
}

/// argv0 仅用于进程参数。打开和执行始终使用 entry，不能按显示名重开。
pub(crate) fn fork_exec_named(
    entry: &Path,
    argv0: &Path,
    args: &[String],
    env: &[(&str, String)],
    sandbox: &crate::sandbox::SandboxPolicy,
    log: Option<LogTarget<'_>>,
    ro_mounts: &[crate::sandbox::PreparedMount],
    mode: LaunchMode<'_>,
) -> io::Result<Launch> {
    // M7:fork 前预构建 seccomp BPF 程序(子进程内零堆分配)
    #[cfg(target_os = "linux")]
    let seccomp_prog = sandbox.seccomp.then(crate::sandbox::SeccompProg::default_blacklist);
    #[cfg(not(target_os = "linux"))]
    let seccomp_prog: Option<crate::sandbox::SeccompProg> = None;
    #[cfg(not(target_os = "linux"))]
    if sandbox.has_linux_only_features() || !ro_mounts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux sandbox isolation, seccomp, and ro_mounts are unsupported on this platform",
        ));
    }
    // M10:fork 前预构建日志路径 CString(如父目录不存在先创建)
    let log_fd = match &log {
        Some(LogTarget::Pinned(file)) => Some(std::os::fd::AsRawFd::as_raw_fd(*file)),
        _ => None,
    };
    let log_c = if let Some(LogTarget::Path(lp)) = log {
        if let Some(dir) = lp.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        Some(CString::new(lp.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "日志路径含 NUL"))?)
    } else {
        None
    };
    // —— fork 前完成全部构建(fail-fast;本阶段不持任何 fd,错误即返)——
    let entry_c = CString::new(entry.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "入口路径含 NUL"))?;
    let mut argv: Vec<CString> = Vec::with_capacity(args.len() + 1);
    argv.push(CString::new(argv0.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "argv[0] 含 NUL"))?);
    for a in args {
        argv.push(CString::new(a.as_str()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "参数含 NUL"))?);
    }
    // An isolated root requires real managed quotas, pinned logs, an unprivileged
    // identity and exactly one bind. Never degrade to ordinary fork on failure.
    let strict = sandbox.isolate_pid;
    if strict && !(matches!(&mode, LaunchMode::Managed(_, cg) if cg.is_some())
        && sandbox.isolate_net && sandbox.isolate_mnt && sandbox.isolate_uts_ipc
        && sandbox.seccomp && sandbox.no_new_privs && log_fd.is_some()
        && [sandbox.uid, sandbox.gid].iter().all(|id| matches!(id, Some(v) if *v > 0 && *v < u32::MAX))
        && ro_mounts.len() == 1)
    { return Err(io::Error::from(io::ErrorKind::PermissionDenied)); }
    let mut envs: Vec<CString> = std::env::vars_os().filter(|_| !strict)
        // std Command::env 语义:被覆盖键的继承项先剔除,不留同名重复条目
        .filter(|(k, _)| !env.iter().any(|(o, _)| k.as_os_str() == OsStr::new(*o)))
        .filter_map(|(k, v)| CString::new(format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).ok())
        .collect();
    for (k, v) in env {
        if strict && *k != abi::ENV_AID { continue; }
        envs.push(CString::new(format!("{k}={v}")).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "环境值含 NUL"))?);
    }
    // cgroup 入组:调用方传 cgroup 目录,实际写入其下 cgroup.procs 文件
    // (M2 起为 exec 前入组,进程从第一条指令起受限;旧称"attach 语义"已消亡)
    let cgroup_procs = match &mode {
        LaunchMode::Standalone(path) => *path,
        LaunchMode::Managed(_, group) => group.as_ref().map(|g| g.path()),
    };
    let procs_c = cgroup_procs
        .map(|p| CString::new(p.join("cgroup.procs").as_os_str().as_bytes()))
        .transpose()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cgroup 路径含 NUL"))?;
    // Linux opens the entry and executes the verified fd. Other Unix targets
    // use execve(entry path), which is the native portable API on macOS.
    #[cfg(target_os = "linux")]
    let fd_entry = unsafe { libc::open(entry_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    #[cfg(target_os = "linux")]
    if fd_entry < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    let procfd_c = match CString::new(format!("/proc/self/fd/{fd_entry}")) {
        Ok(s) => s,
        Err(_) => {
            unsafe { libc::close(fd_entry) };
            return Err(io::Error::new(io::ErrorKind::InvalidData, "procfd 路径含 NUL"));
        }
    };
    let mut pipefds = [0i32; 2];
    #[cfg(target_os = "linux")]
    if unsafe { libc::pipe2(pipefds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        unsafe { libc::close(fd_entry) };
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    {
        // macOS has pipe but no pipe2. Set close-on-exec before fork so an
        // unsuccessful exec can still be reported without leaking descriptors.
        if unsafe { libc::pipe(pipefds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in pipefds {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } != 0 {
                unsafe {
                    libc::close(pipefds[0]);
                    libc::close(pipefds[1]);
                }
                return Err(io::Error::last_os_error());
            }
        }
    }
    let (pipe_r, pipe_w) = (pipefds[0], pipefds[1]);

    // —— argv/envp 指针数组(C 惯例:以 null 结尾)——
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let mut envp_p: Vec<*const libc::c_char> = envs.iter().map(|c| c.as_ptr()).collect();
    #[cfg(target_os = "linux")]
    let mut host_pid = *b"RONGOS_HOST_PID=00000000000\0";
    #[cfg(target_os = "linux")]
    if strict { envp_p.push(std::ptr::null()); }
    envp_p.push(std::ptr::null());
    #[cfg(target_os = "linux")]
    let empty = b"\0";
    // 仅串行 fork 和父进程登记。子进程只 exec/_exit，不触碰继承的锁。
    let registration = match &mode {
        LaunchMode::Managed(table, _) => Some(table.lock().unwrap()),
        LaunchMode::Standalone(_) => None,
    };
    // CLONE_NEWPID must be set at process creation, not by unshare in the
    // already-forked child. The supervised pid is the namespace init: when
    // it exits (including SIGKILL), the kernel reaps all remaining processes.
    #[cfg(target_os = "linux")]
    let pid = if strict {
        unsafe { libc::syscall(libc::SYS_clone, libc::CLONE_NEWPID | libc::SIGCHLD,
            0usize, 0usize, 0usize, 0usize) as libc::pid_t }
    } else { unsafe { libc::fork() } };
    #[cfg(not(target_os = "linux"))]
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => {
            let err = io::Error::last_os_error();
            drop(registration);
            unsafe { libc::close(pipe_r); libc::close(pipe_w) };
            #[cfg(target_os = "linux")]
            unsafe { libc::close(fd_entry) };
            Err(err)
        }
        0 => unsafe {
            // 子进程:仅 async-signal-safe 调用
            if let Some(p) = &procs_c {
                // 把自身 pid 手写十进制进栈缓冲(不可分配),写入 cgroup.procs;失败不阻止启动
                let mut buf = [0u8; 16];
                let mut i = buf.len();
                // Writing zero moves the caller, not PID 1 of the parent namespace.
                let mut v = if strict { 0 } else { libc::getpid() as u32 };
                loop {
                    i -= 1;
                    buf[i] = b'0' + (v % 10) as u8;
                    v /= 10;
                    if v == 0 { break; }
                }
                let cfd = libc::open(p.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                let mut attached = false;
                if cfd >= 0 {
                    attached = libc::write(cfd, buf[i..].as_ptr().cast(), buf.len() - i) == (buf.len() - i) as isize;
                    libc::close(cfd);
                }
                if strict && !attached { report_denied(pipe_w); }
            }
            // M10:per-agent stdout/stderr 重定向到日志文件(在降权/seccomp 之前打开 fd,再 dup2 至 1/2)
            if let Some(fd) = log_fd {
                // 管理路径只复制已固定文件，不再按可变路径打开。原 fd 带 CLOEXEC。
                let stdout = libc::dup2(fd, 1);
                let stderr = libc::dup2(fd, 2);
                if strict && (stdout < 0 || stderr < 0) { report_denied(pipe_w); }
            } else if let Some(lp) = &log_c {
                let lfd = libc::open(
                    lp.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                );
                if lfd >= 0 {
                    libc::dup2(lfd, 1);
                    libc::dup2(lfd, 2);
                    libc::close(lfd);
                }
            }
            #[cfg(target_os = "linux")]
            if strict {
                // /proc belongs to the supervising namespace, before chroot.
                let digits = &mut host_pid[b"RONGOS_HOST_PID=".len()..];
                let size = libc::readlink(b"/proc/self\0".as_ptr().cast(), digits.as_mut_ptr().cast(), digits.len()-1);
                if size <= 0 || size as usize >= digits.len()-1 { report_denied(pipe_w); }
                digits[size as usize] = 0;
                envp_p[envs.len()] = host_pid.as_ptr().cast();
                let null = libc::open(b"/dev/null\0".as_ptr().cast(), libc::O_RDONLY);
                if null < 0 || libc::dup2(null, 0) < 0
                    || libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0
                { report_denied(pipe_w); }
            }
            // M7/M10/A1:沙箱隔离(unshare namespaces / private tmpfs / ro_mounts / setgid+setuid / NO_NEW_PRIVS / seccomp-bpf)
            if sandbox.is_active() {
                if let Err(err) = crate::sandbox::apply_in_child(sandbox, seccomp_prog.as_ref(), ro_mounts) {
                    let e = err as u8;
                    let _ = libc::write(pipe_w, &e as *const u8 as *const libc::c_void, 1);
                    libc::_exit(127);
                }
            }
            #[cfg(target_os = "linux")]
            {
                // raw syscall:libc 0.2.191 musl target 无 execveat 包装,统一走 SYS_execveat
                libc::syscall(libc::SYS_execveat, fd_entry, empty.as_ptr(), argv_p.as_ptr(), envp_p.as_ptr(), libc::AT_EMPTY_PATH);
                // 伪 ENOENT(Apple Rosetta/OrbStack 翻译层对 fork 后的 AT_EMPTY_PATH 不实现):
                // 回退 /proc/self/fd/<fd> 路径 execveat,内核按 fd 已打开文件重开,仍无路径 TOCTOU。
                // 仅 ENOENT 触发——真实内核的 AT_EMPTY_PATH 失败(ENOEXEC/EACCES 等)语义明确,不得掩盖。
                if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                    libc::syscall(libc::SYS_execveat, fd_entry, procfd_c.as_ptr(), argv_p.as_ptr(), envp_p.as_ptr(), 0);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                libc::execve(entry_c.as_ptr(), argv_p.as_ptr(), envp_p.as_ptr());
            }
            // exec 失败:回传 errno 一个字节,父进程读到此即知 exec 未成功
            let e = io::Error::last_os_error().raw_os_error().unwrap_or(127) as u8;
            let _ = libc::write(pipe_w, &e as *const u8 as *const libc::c_void, 1);
            libc::_exit(127);
        },
        pid => {
            let child = Launch::new(pid as u32);
            if let Some(mut table) = registration {
                table.begin_launch(&child, log_fd);
            }
            // 表锁已释放，管道读取和独立调用方的阻塞等待均在锁外。
            unsafe {
                libc::close(pipe_w);
                #[cfg(target_os = "linux")]
                libc::close(fd_entry);
                let mut b = [0u8; 1];
                let n = loop {
                    let n = libc::read(pipe_r, b.as_mut_ptr().cast(), 1);
                    if n >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        break n;
                    }
                };
                libc::close(pipe_r);
                if n == 1 {
                    if let LaunchMode::Managed(table, group) = mode {
                        table.lock().unwrap().fail_launch(child, group);
                    } else {
                        // 公开 fork_exec_* 无 daemon reaper，仍负责收取失败子进程。
                        while libc::waitpid(pid, std::ptr::null_mut(), 0) < 0
                            && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {}
                    }
                    return Err(io::Error::from_raw_os_error(b[0] as i32));
                }
            }
            Ok(child)
        }
    }
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn non_linux_spawn_uses_execve_entry_path() {
        let pid = fork_exec(
            Path::new("/bin/sh"),
            &["-c".into(), "exit 0".into()],
            &[],
            None,
        )
        .unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid as i32, &mut status, 0) }, pid as i32);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }
}
