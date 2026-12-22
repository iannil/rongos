//! After fork: only prebuilt data, raw syscalls, async-signal-safe operations
//! and _exit. Never drop inherited Rust objects, take locks or build an error.
use super::{filter::Filter, Deadline};
use libc::*;
use std::{ffi::CString, fs::File, os::fd::AsRawFd, ptr};

pub(super) struct Input {
    pub _strings: [CString; 3],
    pub argv: [*const c_char; 4],
    pub descriptors: [File; 7],
    pub deadline: Deadline,
    pub asset: Option<(i32, u64)>,
    pub uid: u32,
    pub gid: u32,
    pub stage: i32,
    pub filter: Filter,
    pub workspace: i32,
    pub procs: i32,
}

unsafe fn attach(fd: c_long, target: *const c_char) -> bool {
    fd >= 0
        && syscall(
            SYS_move_mount,
            fd,
            c"".as_ptr(),
            AT_FDCWD,
            target,
            MOVE_MOUNT_F_EMPTY_PATH,
        ) == 0
}

unsafe fn mounts(input: &Input) -> bool {
    let dot = c".".as_ptr();
    let work = c"work".as_ptr();
    let flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    let null = ptr::null();
    // open_tree checks the source mount's namespace. Clone while the pinned
    // workspace still belongs to ours; never attach or change the source.
    let tree = syscall(
        SYS_open_tree,
        input.workspace,
        c"".as_ptr(),
        AT_EMPTY_PATH as u32 | OPEN_TREE_CLONE,
    );
    // unshare remaps cwd, but not inherited fd paths, into the new tree.
    if tree < 0
        || fchdir(input.stage) != 0
        || syscall(
            SYS_unshare,
            CLONE_NEWNET | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC,
        ) != 0
        || mount(null, c"/".as_ptr(), null, MS_REC | MS_PRIVATE, ptr::null()) != 0
    {
        return false;
    }

    let fs = syscall(SYS_fsopen, c"tmpfs".as_ptr(), FSOPEN_CLOEXEC);
    // Linux UAPI fsconfig_command.
    const SET_STRING: c_int = 1;
    const CREATE: c_int = 6;
    if fs < 0
        || syscall(
            SYS_fsconfig,
            fs,
            SET_STRING,
            c"size".as_ptr(),
            c"9m".as_ptr(),
            0,
        ) != 0
        || syscall(SYS_fsconfig, fs, CREATE, null, null, 0) != 0
    {
        return false;
    }
    let root = syscall(SYS_fsmount, fs, FSMOUNT_CLOEXEC, flags);
    if !attach(root, dot) || fchdir(root as i32) != 0 {
        return false;
    }
    umask(0);
    // The detached clone was outside the recursive propagation change above.
    // The parent independently checks both mounts in the blocked child's mountinfo.
    if mkdir(work, 0o700) != 0
        || !attach(tree, work)
        || mount(null, work, null, MS_PRIVATE | MS_REC, ptr::null()) != 0
        || mount(null, work, null, MS_BIND | MS_REMOUNT | flags, ptr::null()) != 0
    {
        return false;
    }

    // Anonymous sealed memfds aren't ordinary namespace mounts. Materialize
    // exactly the pinned bytes on our tmpfs, then freeze the whole filesystem.
    if let Some((source, len)) = input.asset {
        let out = syscall(
            SYS_openat,
            AT_FDCWD,
            c"asset".as_ptr(),
            O_WRONLY | O_CREAT | O_EXCL,
            0o444,
        );
        let mut offset: i64 = 0;
        if out < 0
            || syscall(SYS_sendfile, out, source, &mut offset, len) != len as c_long
            || close(out as i32) != 0
        {
            return false;
        }
    }
    chmod(dot, 0o555) == 0
        && mount(null, dot, null, MS_REMOUNT | MS_RDONLY | flags, ptr::null()) == 0
        && chroot(dot) == 0
        && chdir(c"/work".as_ptr()) == 0
}

pub(super) unsafe fn descriptors(files: &[File; 7]) -> bool {
    for (n, file) in files.iter().enumerate() {
        let flags = if n >= 4 { O_CLOEXEC } else { 0 };
        if syscall(SYS_dup3, file.as_raw_fd(), n as i32, flags) != n as c_long {
            return false;
        }
    }
    syscall(SYS_close_range, 7, u32::MAX, 0) == 0
}

pub(super) unsafe fn drop_privileges(uid: u32, gid: u32, filter: &Filter) -> bool {
    // libc set*id wrappers may synchronize with vanished threads (musl).
    let header = [0x20080522u32, 0]; // _LINUX_CAPABILITY_VERSION_3, self
    let empty = [0u32; 6];
    syscall(SYS_setgroups, 0, ptr::null::<gid_t>()) == 0
        && syscall(SYS_setresgid, gid, gid, gid) == 0
        && syscall(SYS_setresuid, uid, uid, uid) == 0
        && syscall(SYS_capset, header.as_ptr(), empty.as_ptr()) == 0
        && getuid() == uid
        && geteuid() == uid
        && getgid() == gid
        && getegid() == gid
        && getgroups(0, ptr::null_mut()) == 0
        && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
        && syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter.prog) == 0
        && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1
        && prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2
}

pub(super) unsafe fn barrier(deadline: Deadline) -> bool {
    let mut buf = [0u8; 2];
    deadline.remaining().is_some()
        && syscall(SYS_write, 5, 0i32.to_ne_bytes().as_ptr(), 4) == 4
        && deadline.readable(6).is_ok()
        && syscall(SYS_read, 6, buf.as_mut_ptr(), 2) == 1
        && buf[0] == b'G'
        && deadline.remaining().is_some()
}

pub(super) unsafe fn join(procs: i32, status: i32) -> bool {
    let n = syscall(SYS_write, procs, b"0".as_ptr(), 1);
    if n == 1 {
        return true;
    }
    let errno = if n < 0 { *__errno_location() } else { EIO };
    syscall(SYS_write, status, &errno, 4);
    false
}

pub(super) unsafe fn run(input: &Input) -> ! {
    if !join(input.procs, input.descriptors[5].as_raw_fd())
        || !mounts(input)
        || !descriptors(&input.descriptors)
        || !drop_privileges(input.uid, input.gid, &input.filter)
        || !barrier(input.deadline)
    {
        _exit(125);
    }
    let env = [ptr::null::<c_char>()];
    syscall(
        SYS_execveat,
        4,
        c"".as_ptr(),
        input.argv.as_ptr(),
        env.as_ptr(),
        AT_EMPTY_PATH,
    );
    let errno = *__errno_location();
    syscall(SYS_write, 5, &errno, 4);
    _exit(126)
}
