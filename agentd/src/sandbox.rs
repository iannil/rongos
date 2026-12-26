//! Agent 沙箱隔离(M7):
//! - Linux namespaces: CLONE_NEWNET(默认断外网,强制经 gateway UDS 出站)、CLONE_NEWUTS | CLONE_NEWIPC
//! - 权限降级: setgid / setuid + PR_SET_NO_NEW_PRIVS
//! - seccomp-bpf: 拦截高危内核攻击面 syscall(mount/reboot/kexec/ptrace/bpf/module 等),返回 EPERM
//!
//! 纪律:策略与 BPF 程序全部在 fork() 前构建完成;子进程内 apply_in_child() 只调用
//! async-signal-safe 的原始 syscall(unshare/setgid/setuid/prctl),零堆分配。

use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::path::{Component, Path};
use std::path::PathBuf;

/// A1:宿主机共享资源库白名单根目录(可用 RONGOS_SHARED_ROOT 覆盖)
pub const DEFAULT_SHARED_ROOT: &str = "/var/lib/rongos/shared";
/// A1:沙箱内允许只读挂载的目标前缀
pub const ALLOWED_MOUNT_PREFIX: &str = "/mnt/rongos/";

pub fn shared_root() -> PathBuf {
    std::env::var("RONGOS_SHARED_ROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SHARED_ROOT))
}

/// A1:fork() 前预校验并构造好的只读绑定挂载条目(子进程内零堆分配)
#[derive(Debug, Clone)]
pub struct PreparedMount {
    pub source: CString,
    pub target: CString,
}

/// A1:在 fork() 前校验所有只读挂载声明并构造 CString。
/// - 要求 isolate_mnt=true(否则返回 EPERM,绝不污染宿主全局挂载表)
/// - source 必须在 canonicalize(shared_root) 内且为目录(防 .. 与 symlink 逃逸)
/// - target 必须以 /mnt/rongos/ 开头且不含 .. 组件
#[cfg(target_os = "linux")]
pub fn prepare_ro_mounts(
    mounts: &[abi::MountSpec],
    policy: &SandboxPolicy,
) -> Result<Vec<PreparedMount>, (u16, String)> {
    if mounts.is_empty() {
        return Ok(Vec::new());
    }
    if !policy.isolate_mnt {
        return Err((
            abi::EPERM,
            "ro_mounts 需要启用 mount namespace 隔离 (isolate_mnt=true)".into(),
        ));
    }
    if mounts.len() > abi::MAX_RO_MOUNTS {
        return Err((
            abi::EINVAL,
            format!("ro_mounts 数量超限: {} > {}", mounts.len(), abi::MAX_RO_MOUNTS),
        ));
    }
    // An administrator may place strict read-only inputs on a separate volume.
    // This does not add any source to the ordinary mount allowlist.
    let root = if policy.isolate_pid {
        std::env::var_os("RONGOS_ISOLATED_ROOT").map(PathBuf::from).unwrap_or_else(shared_root)
    } else { shared_root() };
    if policy.isolate_pid && !root.is_absolute() {
        return Err((abi::EPERM, "isolated root must be absolute".into()));
    }
    let canon_root = std::fs::canonicalize(&root).map_err(|e| {
        (
            abi::EINVAL,
            format!("共享资源根目录不可用 ({}): {e}", root.display()),
        )
    })?;
    let mut prepared = Vec::with_capacity(mounts.len());
    for m in mounts {
        let src = std::fs::canonicalize(&m.source).map_err(|e| {
            (abi::EINVAL, format!("ro_mount 源路径无效 ({}): {e}", m.source))
        })?;
        if !src.starts_with(&canon_root) {
            return Err((
                abi::EINVAL,
                format!(
                    "ro_mount 源路径越出共享根目录 {}: {}",
                    canon_root.display(),
                    m.source
                ),
            ));
        }
        if !src.is_dir() {
            return Err((abi::EINVAL, format!("ro_mount 源路径必须为目录: {}", m.source)));
        }
        if !m.target.starts_with(ALLOWED_MOUNT_PREFIX)
            || m.target.len() <= ALLOWED_MOUNT_PREFIX.len()
        {
            return Err((
                abi::EINVAL,
                format!("ro_mount 目标路径必须位于 {ALLOWED_MOUNT_PREFIX} 下: {}", m.target),
            ));
        }
        let target_path = Path::new(&m.target);
        if target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err((
                abi::EINVAL,
                format!("ro_mount 目标路径禁止相对组件: {}", m.target),
            ));
        }
        if !target_path.exists() {
            std::fs::create_dir_all(target_path).map_err(|e| {
                (abi::EINVAL, format!("创建 ro_mount 挂载点失败 ({}): {e}", m.target))
            })?;
        }
        if policy.isolate_pid {
            // A strict root must not alias the host root, a writable mountpoint
            // or a symlink into a different tree. Never accept a nested bind.
            use std::os::unix::fs::MetadataExt;
            let trusted = |p: &Path| p.symlink_metadata().is_ok_and(|m|
                m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0);
            if root != canon_root || src == canon_root || src.as_os_str() != std::ffi::OsStr::new(&m.source)
                || target_path.canonicalize().ok().as_deref() != Some(target_path)
                || !target_path.ancestors().all(trusted)
                || !src.ancestors().take_while(|p| p.starts_with(&canon_root)).all(trusted)
            { return Err((abi::EPERM, "untrusted root bind".into())); }
        }
        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| (abi::EINVAL, "ro_mount 源路径含 NUL".into()))?;
        let dst_c = CString::new(target_path.as_os_str().as_bytes())
            .map_err(|_| (abi::EINVAL, "ro_mount 目标路径含 NUL".into()))?;
        prepared.push(PreparedMount { source: src_c, target: dst_c });
    }
    Ok(prepared)
}

#[cfg(not(target_os = "linux"))]
pub fn prepare_ro_mounts(
    mounts: &[abi::MountSpec],
    policy: &SandboxPolicy,
) -> Result<Vec<PreparedMount>, (u16, String)> {
    if policy.has_linux_only_features() || !mounts.is_empty() {
        return Err((
            libc::EOPNOTSUPP as u16,
            "Linux sandbox isolation and ro_mounts are unsupported on this platform".into(),
        ));
    }
    Ok(Vec::new())
}

/// Agent 沙箱策略(由 manifest 与全局 env RONGOS_SANDBOX 合并生成)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// CLONE_NEWNET:隔离网络命名空间(无外网接口,强制走 gateway UDS)
    pub isolate_net: bool,
    /// Opt-in PID 1 + read-only root profile (requires managed launch).
    pub isolate_pid: bool,
    /// CLONE_NEWUTS | CLONE_NEWIPC
    pub isolate_uts_ipc: bool,
    /// M10:CLONE_NEWNS 隔离挂载命名空间(MS_REC|MS_PRIVATE + 独立私有 tmpfs /tmp)
    pub isolate_mnt: bool,
    /// 非 root 降权目标 UID/GID(None = 保持当前)
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// PR_SET_NO_NEW_PRIVS=1(阻止 setuid 提权;启用 seccomp 时自动开启)
    pub no_new_privs: bool,
    /// 安装默认 seccomp-bpf 黑名单过滤高危系统调用
    pub seccomp: bool,
}

impl SandboxPolicy {
    pub fn disabled() -> Self {
        Self::default()
    }

    /// 从环境变量 RONGOS_SANDBOX=1 / RONGOS_AGENT_UID / RONGOS_AGENT_GID 读取全局默认策略
    pub fn from_env() -> Self {
        let enabled = std::env::var("RONGOS_SANDBOX").ok().as_deref() == Some("1");
        let uid = std::env::var("RONGOS_AGENT_UID").ok().and_then(|v| v.parse().ok());
        let gid = std::env::var("RONGOS_AGENT_GID").ok().and_then(|v| v.parse().ok());
        Self {
            isolate_net: enabled,
            isolate_pid: false,
            isolate_uts_ipc: enabled,
            isolate_mnt: enabled,
            uid,
            gid,
            no_new_privs: enabled,
            seccomp: enabled,
        }
    }

    pub fn is_active(&self) -> bool {
        self.isolate_net || self.isolate_pid
            || self.isolate_uts_ipc
            || self.isolate_mnt
            || self.uid.is_some()
            || self.gid.is_some()
            || self.no_new_privs
            || self.seccomp
    }

    /// Linux-only protection must never be silently omitted on another host.
    pub fn has_linux_only_features(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            false
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.isolate_pid || self.isolate_net || self.isolate_uts_ipc || self.isolate_mnt || self.no_new_privs || self.seccomp
        }
    }
}

// —— seccomp-bpf 原始结构(零外部 crate,双架构 x86_64 / aarch64 对齐 Linux ABI) ——

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

#[cfg(target_os = "linux")]
const BPF_LD: u16 = 0x00;
#[cfg(target_os = "linux")]
const BPF_W: u16 = 0x00;
#[cfg(target_os = "linux")]
const BPF_ABS: u16 = 0x20;
#[cfg(target_os = "linux")]
const BPF_JMP: u16 = 0x05;
#[cfg(target_os = "linux")]
const BPF_JEQ: u16 = 0x10;
#[cfg(target_os = "linux")]
const BPF_K: u16 = 0x00;
#[cfg(target_os = "linux")]
const BPF_RET: u16 = 0x06;

#[cfg(target_os = "linux")]
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
#[cfg(target_os = "linux")]
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
#[cfg(target_os = "linux")]
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

/// offsetof(struct seccomp_data, nr) = 0
#[cfg(target_os = "linux")]
const OFFSET_NR: u32 = 0;
/// offsetof(struct seccomp_data, arch) = 4
#[cfg(target_os = "linux")]
const OFFSET_ARCH: u32 = 4;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const AUDIT_ARCH: u32 = 0xc000_00b7;
#[cfg(all(target_os = "linux", not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
const AUDIT_ARCH: u32 = 0;

/// 预构建的 seccomp-bpf 程序(在 fork() 前构造,子进程只读其指针)
#[cfg(target_os = "linux")]
pub struct SeccompProg {
    insns: Vec<SockFilter>,
}

#[cfg(not(target_os = "linux"))]
pub struct SeccompProg;

/// 高危内核攻击面 syscall 列表(拦截并返回 EPERM)
#[cfg(target_os = "linux")]
fn blocked_syscalls() -> Vec<u32> {
    vec![
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_reboot as u32,
        libc::SYS_swapon as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_ptrace as u32,
        libc::SYS_bpf as u32,
        libc::SYS_perf_event_open as u32,
    ]
}

#[cfg(target_os = "linux")]
impl SeccompProg {
    /// 构建默认黑名单 BPF 程序:
    /// 1. 校验 arch == 本机 AUDIT_ARCH(防 32-bit 兼容号绕过)
    /// 2. 读取 nr,命中黑名单返回 SECCOMP_RET_ERRNO | EPERM
    /// 3. 其余放行 SECCOMP_RET_ALLOW
    pub fn default_blacklist() -> Self {
        let denied = blocked_syscalls();
        let mut insns = Vec::with_capacity(denied.len() + 5);
        // [0] load arch
        insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_ARCH });
        // [1] if arch == AUDIT_ARCH goto next, else goto deny_idx
        let deny_offset_from_arch = (denied.len() + 2) as u8;
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: deny_offset_from_arch,
            k: AUDIT_ARCH,
        });
        // [2] load nr
        insns.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });
        // [3 .. 3+N-1] compare each blocked syscall; if match jump to deny
        for (idx, nr) in denied.iter().enumerate() {
            let remaining_checks = (denied.len() - 1 - idx) as u8;
            // allow is immediately after checks (offset = remaining_checks), deny is 1 past allow
            let jt_to_deny = remaining_checks + 1;
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: jt_to_deny,
                jf: 0,
                k: *nr,
            });
        }
        // allow
        insns.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
        // deny (EPERM)
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        });
        Self { insns }
    }

    pub fn len(&self) -> usize {
        self.insns.len()
    }

    pub fn as_fprog(&self) -> SockFprog {
        SockFprog {
            len: self.insns.len() as u16,
            filter: self.insns.as_ptr(),
        }
    }
}

/// 在 fork() 后的子进程内执行沙箱加固(仅 async-signal-safe 原始 syscall)。
/// 返回 Ok(()) 或具体失败的 errno。
#[cfg(target_os = "linux")]
pub unsafe fn apply_in_child(
    policy: &SandboxPolicy,
    seccomp_prog: Option<&SeccompProg>,
    ro_mounts: &[PreparedMount],
) -> Result<(), i32> {
    let mut ns_flags: libc::c_int = 0;
    if policy.isolate_net {
        ns_flags |= libc::CLONE_NEWNET;
    }
    if policy.isolate_uts_ipc {
        ns_flags |= libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
    }
    if policy.isolate_mnt {
        ns_flags |= libc::CLONE_NEWNS;
    }
    if ns_flags != 0 && libc::unshare(ns_flags) != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
    }
    // M10:mount namespace 私有化 + 为 agent 挂载独立私有 tmpfs /tmp(隔离宿主 /tmp,失败即 fail-closed)
    if policy.isolate_mnt {
        let root_c = b"/\0".as_ptr() as *const libc::c_char;
        if libc::mount(
            std::ptr::null(),
            root_c,
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
        // A1:先执行受控只读绑定挂载(MS_BIND + 二次 MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV,fail-closed),
        // 再覆盖私有 /tmp tmpfs(避免源路径位于 /tmp 测试目录时被提前遮蔽)
        for m in ro_mounts {
            if libc::mount(
                m.source.as_ptr(),
                m.target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | if policy.isolate_pid { 0 } else { libc::MS_REC },
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
            }
            if libc::mount(
                std::ptr::null(),
                m.target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                std::ptr::null(),
            ) != 0
            {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
            }
        }
        let tmp_c = b"/tmp\0".as_ptr() as *const libc::c_char;
        let tmpfs_c = b"tmpfs\0".as_ptr() as *const libc::c_char;
        let opts_c = b"mode=1777,size=64m\0".as_ptr() as *const libc::c_void;
        if libc::mount(
            tmpfs_c,
            tmp_c,
            tmpfs_c,
            libc::MS_NOSUID | libc::MS_NODEV,
            opts_c,
        ) != 0
        {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if policy.isolate_pid {
        // Only the prepared bind is reachable. No proc, production sockets, shared
        // backing path, credentials, writable host cwd or supplementary groups.
        if libc::getpid() != 1 || ro_mounts.len() != 1
            || libc::chroot(ro_mounts[0].target.as_ptr()) != 0
            || libc::chdir(b"/\0".as_ptr().cast()) != 0
            // raw clone has no libc fork handlers: avoid libc setxid broadcasts.
            || libc::syscall(libc::SYS_setgroups, 0usize, 0usize) != 0
        { return Err(libc::EPERM); }
    }
    if let Some(gid) = policy.gid {
        let failed = if policy.isolate_pid { libc::syscall(libc::SYS_setgid, gid) != 0 }
            else { libc::setgid(gid) != 0 };
        if failed {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if let Some(uid) = policy.uid {
        let failed = if policy.isolate_pid { libc::syscall(libc::SYS_setuid, uid) != 0 }
            else { libc::setuid(uid) != 0 };
        if failed {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if policy.no_new_privs || policy.seccomp {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if policy.seccomp {
        if let Some(prog) = seccomp_prog {
            let fprog = prog.as_fprog();
            if libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &fprog as *const SockFprog,
                0,
                0,
            ) != 0
            {
                return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
            }
        }
    }
    Ok(())
}

/// Non-Linux keeps the safe uid/gid downgrade available. Linux-only
/// isolation and seccomp are rejected so callers never receive a false
/// indication that the requested protection was installed.
#[cfg(not(target_os = "linux"))]
pub unsafe fn apply_in_child(
    policy: &SandboxPolicy,
    _seccomp_prog: Option<&SeccompProg>,
    ro_mounts: &[PreparedMount],
) -> Result<(), i32> {
    if policy.has_linux_only_features() || !ro_mounts.is_empty() {
        return Err(libc::EOPNOTSUPP);
    }
    if let Some(gid) = policy.gid {
        if libc::setgid(gid) != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    if let Some(uid) = policy.uid {
        if libc::setuid(uid) != 0 {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EPERM));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn seccomp_program_builds_valid_bpf_structure() {
        let prog = SeccompProg::default_blacklist();
        assert!(prog.len() >= 15);
        assert_eq!(prog.insns[0].k, OFFSET_ARCH);
        assert_eq!(prog.insns[1].k, AUDIT_ARCH);
        assert_eq!(prog.insns[2].k, OFFSET_NR);
        let last = prog.insns.last().unwrap();
        assert_eq!(last.k, SECCOMP_RET_ERRNO | (libc::EPERM as u32));
        let allow = &prog.insns[prog.insns.len() - 2];
        assert_eq!(allow.k, SECCOMP_RET_ALLOW);
    }

    #[test]
    fn disabled_policy_is_inactive() {
        assert!(!SandboxPolicy::disabled().is_active());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn disabled_policy_is_a_noop_on_non_linux() {
        let result = unsafe { apply_in_child(&SandboxPolicy::disabled(), None, &[]) };
        assert_eq!(result, Ok(()));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn linux_only_sandbox_features_are_explicitly_unsupported() {
        let mut policy = SandboxPolicy::disabled();
        policy.seccomp = true;
        let result = unsafe { apply_in_child(&policy, None, &[]) };
        assert_eq!(result, Err(libc::EOPNOTSUPP));

        let mounts = vec![abi::MountSpec {
            source: "/tmp".into(),
            target: "/mnt/rongos/test".into(),
        }];
        let err = prepare_ro_mounts(&mounts, &SandboxPolicy::disabled()).unwrap_err();
        assert_eq!(err.0, libc::EOPNOTSUPP as u16);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_ro_mounts_enforces_isolate_mnt_and_shared_root() {
        let mut policy = SandboxPolicy::disabled();
        let mounts = vec![abi::MountSpec {
            source: "/tmp".into(),
            target: "/mnt/rongos/test".into(),
        }];
        let err = prepare_ro_mounts(&mounts, &policy).unwrap_err();
        assert_eq!(err.0, abi::EPERM);

        policy.isolate_mnt = true;
        // 非法 target 前缀
        let bad_target = vec![abi::MountSpec {
            source: "/tmp".into(),
            target: "/etc/passwd".into(),
        }];
        let root = std::env::temp_dir().join(format!("rongos-shared-test-{}", std::process::id()));
        let sub = root.join("kb");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&sub).unwrap();
        std::env::set_var("RONGOS_SHARED_ROOT", &root);

        let err = prepare_ro_mounts(&bad_target, &policy).unwrap_err();
        assert_eq!(err.0, abi::EINVAL);

        // 源路径越界(/tmp 不在 shared_root 下)
        let escape = vec![abi::MountSpec {
            source: "/tmp".into(),
            target: "/mnt/rongos/escape".into(),
        }];
        let err = prepare_ro_mounts(&escape, &policy).unwrap_err();
        assert_eq!(err.0, abi::EINVAL);

        // target 含 .. 组件
        let dotdot = vec![abi::MountSpec {
            source: sub.to_string_lossy().into(),
            target: "/mnt/rongos/../etc".into(),
        }];
        let err = prepare_ro_mounts(&dotdot, &policy).unwrap_err();
        assert_eq!(err.0, abi::EINVAL);

        std::env::remove_var("RONGOS_SHARED_ROOT");
        let _ = std::fs::remove_dir_all(&root);
    }
}
